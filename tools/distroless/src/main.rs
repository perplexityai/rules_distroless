//! Resolves Debian packages and makes the layers of an image without any other program.

mod apt;
mod archive;
mod certs;
mod cli;
mod control;
mod debver;
mod etcfiles;
mod glob;
mod json;
mod layer;
mod locale;
mod lock;
mod pgp;
mod rootfs;
mod tar;
#[cfg(test)]
mod testutil;
mod time;
mod util;

fn main() -> std::process::ExitCode {
    let args: Result<Vec<String>, _> = std::env::args_os()
        .skip(1)
        .map(|arg| arg.into_string())
        .collect();
    let (mut stdout, mut stderr) = (std::io::stdout(), std::io::stderr());
    match args {
        Ok(args) => cli::main(args, &mut stdout, &mut stderr).into(),
        Err(arg) => {
            eprintln!("error: the argument {} is not valid Unicode", arg.display());
            2.into()
        }
    }
}
