fn main() -> std::process::ExitCode {
    // Match the primary CLI when the client closes its end of the pipe.
    #[cfg(unix)]
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_DFL);
    }

    secretspec::integration::terraform::main()
}
