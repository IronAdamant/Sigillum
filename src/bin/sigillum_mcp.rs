fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if let Some(first) = args.first().map(String::as_str) {
        match first {
            "--version" | "-V" | "version" if args.len() == 1 => {
                println!("sigillum-mcp {}", env!("CARGO_PKG_VERSION"));
                return;
            }
            "--help" | "-h" | "help" if args.len() == 1 => {
                println!(
                    "sigillum-mcp {}\nRead-only JSON-RPC 2.0 MCP server over stdio.\n\nUsage:\n  sigillum-mcp              Start stdio MCP server\n  sigillum-mcp --version    Print version\n  sigillum-mcp --help       Print this help",
                    env!("CARGO_PKG_VERSION")
                );
                return;
            }
            other => {
                eprintln!(
                    "sigillum-mcp: unknown argument {other:?} (expected no arguments, --help, or --version)"
                );
                std::process::exit(2);
            }
        }
    }
    std::process::exit(sigillum::mcp::serve(&sigillum::mcp::server()));
}
