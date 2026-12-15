//! psshd's SFTP backend on stdin/stdout, so the real OpenSSH client can drive it with
//! `sftp -D <this binary>` (no ssh, no network). Used by tests/sftp_openssh_symlink.rs.

use psshd_host_tests::sftp::SftpBackend;

#[tokio::main(flavor = "current_thread")]
async fn main() -> std::io::Result<()> {
    let home = std::env::current_dir()?;
    let (mut near, far) = tokio::io::duplex(1024 * 1024);
    russh_sftp::server::run(far, SftpBackend::new(&home)).await;
    let mut stdio = tokio::io::join(tokio::io::stdin(), tokio::io::stdout());
    // Ends once stdin closed and the SFTP loop dropped its end.
    tokio::io::copy_bidirectional(&mut stdio, &mut near).await?;
    Ok(())
}
