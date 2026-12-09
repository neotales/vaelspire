#![forbid(unsafe_code)]
//! Workspace `cargo xtask` runner for Vaelspire Docker/Podman Compose stacks.

use std::env;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stack {
    Traefik,
    Caddy,
}

impl Stack {
    const fn dir_name(self) -> &'static str {
        match self {
            Self::Traefik => "traefik",
            Self::Caddy => "caddy",
        }
    }

    fn compose_rel_path(self) -> PathBuf {
        PathBuf::from("deploy")
            .join("docker")
            .join(self.dir_name())
            .join("compose.yaml")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Action {
    Up { build_bins: bool, detach: bool },
    Down { volumes: bool },
    Logs,
    Ps,
    Config,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ParsedCommand {
    Help,
    Run { stack: Stack, action: Action },
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ComposeCommand {
    program: String,
    prefix_args: Vec<String>,
}

fn usage() -> &'static str {
    "\
Vaelspire workspace task runner (cargo xtask)

USAGE:
  cargo xtask <traefik|caddy> <up|down|logs|ps|config> [OPTIONS]

CARGO ALIASES (.cargo/config.toml):
  cargo traefik-up [--build-bins] [--no-detach]
  cargo traefik-down [--volumes]
  cargo traefik-logs
  cargo caddy-up [--build-bins] [--no-detach]
  cargo caddy-down [--volumes]
  cargo caddy-logs

SUBCOMMANDS:
  up       Build missing release binaries (or pass --build-bins) and start stack
  down     Stop stack (pass --volumes / -v to remove named volumes)
  logs     Follow container logs
  ps       List stack container statuses
  config   Validate and print resolved compose.yaml configuration

OPTIONS:
  --build-bins   Force rebuilding Linux release binaries before compose up
  --no-detach    Run `compose up` in the foreground instead of `-d`
  --volumes, -v  Remove named volumes on `down`
  -h, --help     Show this help message
"
}

fn parse_args<I>(args: I) -> Result<ParsedCommand, String>
where
    I: IntoIterator<Item = String>,
{
    let mut iter = args.into_iter();
    let Some(first) = iter.next() else {
        return Ok(ParsedCommand::Help);
    };
    if matches!(first.as_str(), "-h" | "--help" | "help") {
        return Ok(ParsedCommand::Help);
    }
    let stack = match first.as_str() {
        "traefik" => Stack::Traefik,
        "caddy" => Stack::Caddy,
        other => {
            return Err(format!(
                "unknown stack '{other}' (expected 'traefik' or 'caddy')"
            ));
        }
    };
    let Some(sub) = iter.next() else {
        return Err(format!(
            "missing action for stack '{first}' (expected up, down, logs, ps, or config)"
        ));
    };
    let rest: Vec<String> = iter.collect();
    if rest.iter().any(|a| matches!(a.as_str(), "-h" | "--help")) {
        return Ok(ParsedCommand::Help);
    }

    let action = match sub.as_str() {
        "up" => parse_up_flags(&rest)?,
        "down" => parse_down_flags(&rest)?,
        "logs" if rest.is_empty() => Action::Logs,
        "ps" if rest.is_empty() => Action::Ps,
        "config" if rest.is_empty() => Action::Config,
        "logs" | "ps" | "config" => {
            return Err(format!("unexpected flags for '{sub}': {}", rest.join(" ")));
        }
        other => {
            return Err(format!(
                "unknown action '{other}' (expected up, down, logs, ps, or config)"
            ));
        }
    };
    Ok(ParsedCommand::Run { stack, action })
}

fn parse_up_flags(rest: &[String]) -> Result<Action, String> {
    let mut build_bins = false;
    let mut detach = true;
    for flag in rest {
        match flag.as_str() {
            "--build-bins" => build_bins = true,
            "--no-detach" => detach = false,
            other => return Err(format!("unknown flag '{other}' for 'up'")),
        }
    }
    Ok(Action::Up { build_bins, detach })
}

fn parse_down_flags(rest: &[String]) -> Result<Action, String> {
    let mut volumes = false;
    for flag in rest {
        match flag.as_str() {
            "--volumes" | "-v" => volumes = true,
            other => return Err(format!("unknown flag '{other}' for 'down'")),
        }
    }
    Ok(Action::Down { volumes })
}

fn compose_args(compose_file: &Path, action: Action) -> Vec<String> {
    let mut args = vec!["-f".to_owned(), compose_file.display().to_string()];
    match action {
        Action::Up { detach, .. } => {
            args.push("up".to_owned());
            if detach {
                args.push("-d".to_owned());
            }
            args.push("--build".to_owned());
        }
        Action::Down { volumes } => {
            args.push("down".to_owned());
            if volumes {
                args.push("-v".to_owned());
            }
        }
        Action::Logs => {
            args.push("logs".to_owned());
            args.push("-f".to_owned());
        }
        Action::Ps => {
            args.push("ps".to_owned());
        }
        Action::Config => {
            args.push("config".to_owned());
        }
    }
    args
}

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .map_or_else(|| PathBuf::from("."), Path::to_path_buf)
}

fn parse_compose_override(raw: &str) -> Result<ComposeCommand, String> {
    let mut parts = raw.split_whitespace();
    let Some(program) = parts.next() else {
        return Err("COMPOSE_CMD is set but empty".to_owned());
    };
    Ok(ComposeCommand {
        program: program.to_owned(),
        prefix_args: parts.map(ToOwned::to_owned).collect(),
    })
}

fn detect_compose_command() -> Result<ComposeCommand, String> {
    if let Ok(raw) = env::var("COMPOSE_CMD") {
        return parse_compose_override(&raw);
    }
    let candidates = [
        ("docker", &["compose"][..]),
        ("podman", &["compose"][..]),
        ("docker-compose", &[][..]),
        ("podman-compose", &[][..]),
    ];
    for (program, prefix) in candidates {
        let ok = Command::new(program)
            .args(prefix)
            .arg("version")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|st| st.success());
        if ok {
            return Ok(ComposeCommand {
                program: program.to_owned(),
                prefix_args: prefix.iter().map(|s| (*s).to_owned()).collect(),
            });
        }
    }
    Err("neither `docker compose` nor `podman compose` is available on PATH".to_owned())
}

fn run_step(program: &str, args: &[&str], root: &Path) -> Result<(), String> {
    eprintln!("+ {program} {}", args.join(" "));
    let status = Command::new(program)
        .args(args)
        .current_dir(root)
        .status()
        .map_err(|e| format!("failed to execute `{program}`: {e}"))?;
    if !status.success() {
        return Err(format!("command `{program}` exited with {status}"));
    }
    Ok(())
}

fn ensure_release_binaries(root: &Path, force: bool) -> Result<(), String> {
    let release_dir = root.join("target").join("release");
    let vaelspire_bin = release_dir.join("vaelspire");
    let api_app_bin = release_dir.join("vaelspire-api-app");
    let cargo = env::var("CARGO").unwrap_or_else(|_| "cargo".to_owned());

    if force || !vaelspire_bin.exists() {
        run_step(
            &cargo,
            &[
                "build",
                "--release",
                "-p",
                "vaelspire-cli",
                "--features",
                "embed-ui,postgres,mysql,mssql",
            ],
            root,
        )?;
    }
    if force || !api_app_bin.exists() {
        run_step(
            &cargo,
            &["build", "--release", "-p", "vaelspire-api-app"],
            root,
        )?;
    }
    Ok(())
}

fn execute(parsed: ParsedCommand) -> Result<(), String> {
    let ParsedCommand::Run { stack, action } = parsed else {
        print!("{}", usage());
        return Ok(());
    };

    let root = workspace_root();
    let compose_file = stack.compose_rel_path();
    let full_compose = root.join(&compose_file);
    if !full_compose.exists() {
        return Err(format!("missing compose file {}", full_compose.display()));
    }

    if let Action::Up { build_bins, .. } = action {
        ensure_release_binaries(&root, build_bins)?;
    }

    let compose = detect_compose_command()?;
    let action_args = compose_args(&compose_file, action);
    let mut full_args = compose.prefix_args;
    full_args.extend(action_args);
    let arg_refs: Vec<&str> = full_args.iter().map(String::as_str).collect();
    run_step(&compose.program, &arg_refs, &root)
}

fn main() -> ExitCode {
    match parse_args(env::args().skip(1)).and_then(execute) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("xtask error: {err}\n");
            eprintln!("{}", usage());
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(items: &[&str]) -> Vec<String> {
        items.iter().map(|v| (*v).to_owned()).collect()
    }

    #[test]
    fn parses_stack_actions_and_flags() {
        assert_eq!(parse_args(s(&[])), Ok(ParsedCommand::Help));
        assert_eq!(parse_args(s(&["--help"])), Ok(ParsedCommand::Help));
        assert_eq!(
            parse_args(s(&["traefik", "up"])),
            Ok(ParsedCommand::Run {
                stack: Stack::Traefik,
                action: Action::Up {
                    build_bins: false,
                    detach: true,
                },
            })
        );
        assert_eq!(
            parse_args(s(&["caddy", "up", "--build-bins", "--no-detach"])),
            Ok(ParsedCommand::Run {
                stack: Stack::Caddy,
                action: Action::Up {
                    build_bins: true,
                    detach: false,
                },
            })
        );
        assert_eq!(
            parse_args(s(&["caddy", "down", "-v"])),
            Ok(ParsedCommand::Run {
                stack: Stack::Caddy,
                action: Action::Down { volumes: true },
            })
        );
        assert_eq!(
            parse_args(s(&["traefik", "config"])),
            Ok(ParsedCommand::Run {
                stack: Stack::Traefik,
                action: Action::Config,
            })
        );
        assert!(parse_args(s(&["nginx", "up"])).is_err());
        assert!(parse_args(s(&["traefik", "up", "--bogus"])).is_err());
    }

    #[test]
    fn builds_compose_paths_and_command_args() {
        let traefik_path = Stack::Traefik.compose_rel_path();
        let caddy_path = Stack::Caddy.compose_rel_path();
        assert_eq!(
            traefik_path,
            PathBuf::from("deploy/docker/traefik/compose.yaml")
        );
        assert_eq!(
            caddy_path,
            PathBuf::from("deploy/docker/caddy/compose.yaml")
        );
        assert!(workspace_root().join(&traefik_path).exists());
        assert!(workspace_root().join(&caddy_path).exists());

        assert_eq!(
            compose_args(
                &traefik_path,
                Action::Up {
                    build_bins: false,
                    detach: true,
                }
            ),
            s(&[
                "-f",
                "deploy/docker/traefik/compose.yaml",
                "up",
                "-d",
                "--build"
            ])
        );
        assert_eq!(
            compose_args(&caddy_path, Action::Down { volumes: true }),
            s(&["-f", "deploy/docker/caddy/compose.yaml", "down", "-v"])
        );
    }
}
