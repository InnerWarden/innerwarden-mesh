//! Two mesh nodes in two processes on local ports exchange hybrid-signed
//! signals, and each applies the other's.
//!
//! The parent test makes both nodes' data directories, certificates and
//! ports, then runs this same test binary twice as child processes (each
//! runs [`lab_node_child`], one node). Node A pins B's hybrid key in its
//! config; node B is configured with A's endpoint and certificate only and
//! learns A's hybrid key from its ping. Each broadcasts a block for its own
//! address until its peer has blocked it, and reports what it blocked.

use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::time::{Duration, Instant};

use innerwarden_mesh::config::{MeshConfig, PeerEntry};
use innerwarden_mesh::crypto::NodeIdentity;
use innerwarden_mesh::node::MeshNode;

const CHILD_ENV: &str = "MESH_LAB_CHILD";
const IP_A: &str = "45.33.1.10";
const IP_B: &str = "45.33.1.20";

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn cert_sha(dir: &Path) -> String {
    let (cert, _) = innerwarden_mesh::tls::listener_cert_paths(dir, None, None).unwrap();
    innerwarden_mesh::tls::format_sha256(&innerwarden_mesh::tls::cert_file_sha256(&cert).unwrap())
}

struct Lab {
    dir: PathBuf,
    port: u16,
    sha: String,
    hybrid_key: String,
}

fn lab(root: &Path, name: &str) -> Lab {
    let dir = root.join(name);
    std::fs::create_dir_all(&dir).unwrap();
    let identity = NodeIdentity::load_or_create(&dir.join("mesh-identity.key")).unwrap();
    Lab {
        sha: cert_sha(&dir),
        port: free_port(),
        hybrid_key: identity.hybrid_public_key_b64(),
        dir,
    }
}

fn spawn(me: &Lab, peer: &Lab, pin_key: bool, report: &str, expect: &str) -> Child {
    Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "lab_node_child",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(CHILD_ENV, "1")
        .env("MESH_LAB_DIR", &me.dir)
        .env("MESH_LAB_BIND", format!("127.0.0.1:{}", me.port))
        .env("MESH_LAB_PEER", format!("https://127.0.0.1:{}", peer.port))
        .env("MESH_LAB_PEER_SHA", &peer.sha)
        .env(
            "MESH_LAB_PEER_KEY",
            if pin_key {
                peer.hybrid_key.as_str()
            } else {
                ""
            },
        )
        .env("MESH_LAB_REPORT", report)
        .env("MESH_LAB_EXPECT", expect)
        .spawn()
        .unwrap()
}

fn wait_for(path: &Path, limit: Duration) -> Option<serde_json::Value> {
    let start = Instant::now();
    while start.elapsed() < limit {
        if let Ok(text) = std::fs::read_to_string(path) {
            if let Ok(v) = serde_json::from_str(&text) {
                return Some(v);
            }
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    None
}

#[test]
fn two_nodes_in_two_processes_exchange_hybrid_signals_and_apply_each_others() {
    if std::env::var_os(CHILD_ENV).is_some() {
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let a = lab(root.path(), "a");
    let b = lab(root.path(), "b");
    let mut children = [
        spawn(&a, &b, true, IP_A, IP_B),
        spawn(&b, &a, false, IP_B, IP_A),
    ];

    let ra = wait_for(&a.dir.join("result.json"), Duration::from_secs(90));
    let rb = wait_for(&b.dir.join("result.json"), Duration::from_secs(90));
    for lab in [&a, &b] {
        std::fs::write(lab.dir.join("stop"), b"").unwrap();
    }
    for child in &mut children {
        let status = child.wait().unwrap();
        assert!(status.success(), "a lab node failed: {status}");
    }
    let (ra, rb) = (ra.expect("node A reported"), rb.expect("node B reported"));
    // Each applied the other's signal: A blocked B's address and B blocked A's.
    assert_eq!(ra["blocked"], serde_json::json!(IP_B), "{ra}");
    assert_eq!(rb["blocked"], serde_json::json!(IP_A), "{rb}");
    // Each holds the other's hybrid key: A from its config, B from A's ping.
    assert_eq!(ra["peer_classical_only"], false, "{ra}");
    assert_eq!(rb["peer_classical_only"], false, "{rb}");
    // And each signed with both halves: what the other received verifies
    // against the sender's hybrid key, under the sender's node id.
    assert_eq!(ra["peer_node_id"], rb["node_id"]);
    assert_eq!(rb["peer_node_id"], ra["node_id"]);
}

/// One lab node. Runs only as a child of the test above.
#[test]
fn lab_node_child() {
    if std::env::var_os(CHILD_ENV).is_none() {
        return;
    }
    let var = |k: &str| std::env::var(k).unwrap();
    let dir = PathBuf::from(var("MESH_LAB_DIR"));
    let report = var("MESH_LAB_REPORT");
    let expect = var("MESH_LAB_EXPECT");
    let config = MeshConfig {
        enabled: true,
        bind: var("MESH_LAB_BIND"),
        peers: vec![PeerEntry {
            endpoint: var("MESH_LAB_PEER"),
            public_key: var("MESH_LAB_PEER_KEY"),
            label: Some("lab".to_string()),
            tls_cert_sha256: Some(var("MESH_LAB_PEER_SHA")),
            tls_ca: None,
        }],
        poll_secs: 1,
        auto_broadcast: true,
        max_signals_per_hour: 50,
        max_staged: 100,
        initial_trust: 0.9,
        tls_cert: None,
        tls_key: None,
    };
    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async move {
        let mut node = MeshNode::new(config, &dir).unwrap();
        let (_addr, _listener) = node.start_listener().await.unwrap();

        // Discover the peer (it may still be starting). A pinned hybrid key
        // makes the peer hybrid before any ping; only an answered ping
        // gives it `initial_trust` (until then its signals weigh the
        // minimum and are discarded), so wait for that too.
        let deadline = Instant::now() + Duration::from_secs(40);
        loop {
            node.discover_peers().await;
            let summaries = node.peer_summaries();
            if summaries
                .iter()
                .all(|p| !p.node_id.is_empty() && !p.classical_only && p.trust_score > 0.5)
            {
                break;
            }
            assert!(Instant::now() < deadline, "peer never discovered as hybrid");
            tokio::time::sleep(Duration::from_millis(300)).await;
        }

        // Broadcast our address until the peer's own signal blocks theirs here.
        let mut blocked = None;
        let deadline = Instant::now() + Duration::from_secs(40);
        while blocked.is_none() && Instant::now() < deadline {
            node.broadcast_local_block(&report, "c2_callback", 0.95, b"lab evidence", 3600)
                .await;
            for (ip, _) in node.tick().block_ips {
                if ip == expect {
                    blocked = Some(ip);
                }
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
        let peer = &node.peer_summaries()[0];
        let result = serde_json::json!({
            "node_id": node.node_id(),
            "blocked": blocked,
            "peer_node_id": peer.node_id,
            "peer_classical_only": peer.classical_only,
        });
        std::fs::write(dir.join("result.json"), result.to_string()).unwrap();

        // Keep serving until the parent says stop, so the peer can finish.
        let deadline = Instant::now() + Duration::from_secs(60);
        while !dir.join("stop").exists() && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    });
}
