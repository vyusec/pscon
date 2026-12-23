use std::io::{BufRead, BufReader};
use std::net::TcpListener;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::time::Duration;

struct KillOnDrop(Child);

impl Drop for KillOnDrop {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
fn bridge_serve_uses_next_port_and_reports_fallback() {
    let busy = TcpListener::bind("127.0.0.1:0").expect("reserve busy port");
    let requested = busy.local_addr().expect("busy addr").port();
    let state = std::env::temp_dir().join(format!(
        "pscon-bridge-fallback-{}-{}",
        std::process::id(),
        requested
    ));
    let _ = std::fs::remove_dir_all(&state);
    std::fs::create_dir_all(&state).expect("create temp state");
    let config_path = state.join("config.toml");
    std::fs::write(
        &config_path,
        format!("[bridge]\nbind = \"127.0.0.1\"\nport = {requested}\ntoken = \"test-token\"\n"),
    )
    .expect("write config");

    let mut child = Command::new(env!("CARGO_BIN_EXE_pscon"))
        .arg("--config")
        .arg(&config_path)
        .args(["bridge", "serve"])
        .env("PSCON_HOME", &state)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn pscon bridge");
    let stdout = child.stdout.take().expect("piped stdout");
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        for line in BufReader::new(stdout).lines().map_while(Result::ok) {
            let _ = tx.send(line);
        }
    });
    let guard = KillOnDrop(child);

    let mut seen = Vec::new();
    let listening = loop {
        let line = rx
            .recv_timeout(Duration::from_secs(10))
            .unwrap_or_else(|_| panic!("bridge did not report a port; output: {seen:?}"));
        seen.push(line.clone());
        if line.starts_with("bridge listening on ") {
            break line;
        }
    };

    assert!(
        listening.contains(&format!("(port {requested} was in use)")),
        "fallback reason must be visible: {listening}"
    );
    let actual: u16 = listening
        .split_whitespace()
        .nth(3)
        .and_then(|addr| addr.rsplit(':').next())
        .and_then(|port| port.parse().ok())
        .expect("actual port in listening line");
    assert!(actual > requested, "expected a newer port: {listening}");
    assert_ne!(actual, requested);

    drop(guard);
    drop(busy);
    let _ = std::fs::remove_dir_all(&state);
}
