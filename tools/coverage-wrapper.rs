//! A Cargo workspace wrapper keeps dependencies uninstrumented and reusable.
use std::{env, process::Command};

fn main() {
    let mut args = env::args_os().skip(1);
    let compiler = args.next().expect("Cargo must pass a rustc path");
    let args: Vec<_> = args.collect();
    let mut command = Command::new(compiler);
    command.args(&args);
    if args.iter().any(|v| v == "--crate-name") && !args.iter().any(|v| v == "build_script_build") {
        command.args(["-Cinstrument-coverage", "-Cstrip=none", "-Copt-level=0"]);
    }
    let result = command.status().expect("rustc failed to run");
    std::process::exit(result.code().unwrap_or(1));
}
