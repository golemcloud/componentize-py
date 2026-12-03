use core::net::Ipv4Addr;
use std::{
    fs,
    io::{Read as _, Write as _},
    path::{Path, PathBuf},
    process::Stdio,
    thread::sleep,
    time::Duration,
};

use assert_cmd::{Command, cargo};
use flate2::bufread::GzDecoder;
use fs_extra::dir::CopyOptions;
use predicates::prelude::{PredicateBooleanExt, predicate};
use tar::Archive;

fn write_test_registry(directory: &Path, package: &str, wit: &str) -> anyhow::Result<PathBuf> {
    let (namespace, name) = package.split_once(':').unwrap();
    let mut resolve = wit_parser::Resolve::new();
    let package_id = resolve.push_str("registry.wit", wit)?;
    let version = resolve.packages[package_id]
        .name
        .version
        .as_ref()
        .unwrap()
        .to_string();
    let root = directory.join("registry");
    let package_path = root
        .join(namespace)
        .join(name)
        .join(format!("{version}.wasm"));
    fs::create_dir_all(package_path.parent().unwrap())?;
    fs::write(package_path, wit_component::encode(&resolve, package_id)?)?;

    let config = directory.join("registry.toml");
    fs::write(
        &config,
        format!(
            r#"[namespace_registries]
test = "test.invalid"

[registry."test.invalid".local]
root = {:?}
"#,
            root
        ),
    )?;
    Ok(config)
}

#[test]
fn componentizes_remote_target_without_local_wit() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let config = write_test_registry(
        dir.path(),
        "test:registry",
        "package test:registry@1.2.3;\nworld command { export marker: func() -> string; }",
    )?;
    fs::write(
        dir.path().join("app.py"),
        "import wit\n\n@wit.guest\nclass App(wit.WorldExports):\n    def marker(self) -> str:\n        return \"registry\"\n",
    )?;

    cargo::cargo_bin_cmd!("componentize-py")
        .current_dir(dir.path())
        .args([
            "--no-default-registries",
            "--registry-config",
            config.to_str().unwrap(),
            "-w",
            "test:registry/command@1.2.3",
            "componentize",
            "app",
            "-o",
            "app.wasm",
        ])
        .assert()
        .success();
    assert!(dir.path().join("app.wasm").is_file());
    Ok(())
}

#[test]
fn remote_intersector_preserves_local_default_target() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let config = write_test_registry(
        dir.path(),
        "test:registry",
        "package test:registry@1.2.3;\nworld limiter { export marker: func() -> u32; }",
    )?;
    fs::write(
        dir.path().join("local.wit"),
        "package test:local@1.0.0;\nworld local { export marker: func() -> string; }",
    )?;
    fs::write(
        dir.path().join("app.py"),
        "import wit\n\n@wit.guest\nclass App(wit.WorldExports):\n    def marker(self) -> str:\n        return \"local\"\n",
    )?;

    cargo::cargo_bin_cmd!("componentize-py")
        .current_dir(dir.path())
        .args([
            "--no-default-registries",
            "--registry-config",
            config.to_str().unwrap(),
            "-d",
            "local.wit",
            "componentize",
            "app",
            "--intersect-world",
            "test:registry/limiter@1.2.3",
            "-o",
            "app.wasm",
        ])
        .assert()
        .success();

    let bytes = fs::read(dir.path().join("app.wasm"))?;
    let wit_component::DecodedWasm::Component(resolve, world) = wit_component::decode(&bytes)?
    else {
        anyhow::bail!("expected a component");
    };
    let wit_parser::WorldItem::Function(marker) =
        &resolve.worlds[world].exports[&wit_parser::WorldKey::Name("marker".into())]
    else {
        anyhow::bail!("expected the marker function");
    };
    assert_eq!(marker.result, Some(wit_parser::Type::String));
    Ok(())
}

#[test]
fn cli_example() -> anyhow::Result<()> {
    test_cli_example("cli", "wasi:cli/command@0.2.0")
}

#[test]
fn cli_p3_example() -> anyhow::Result<()> {
    test_cli_example("cli-p3", "wasi:cli/command@0.3.0")
}

fn test_cli_example(name: &str, world: &str) -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    fs_extra::copy_items(
        &[format!("./examples/{name}").as_str(), "./wit"],
        dir.path(),
        &CopyOptions::new(),
    )?;
    let path = dir.path().join(name);

    cargo::cargo_bin_cmd!("componentize-py")
        .current_dir(&path)
        .args([
            "-d",
            "../wit",
            "-w",
            world,
            "componentize",
            "app",
            "-o",
            "cli.wasm",
        ])
        .assert()
        .success()
        .stdout("Component built successfully\n");

    Command::new("wasmtime")
        .current_dir(&path)
        .args(["run", "-Sp3", "-Wcomponent-model-async", "cli.wasm"])
        .assert()
        .success()
        .stdout("Hello, world!\n");

    Ok(())
}

#[test]
fn http_example() -> anyhow::Result<()> {
    test_http_example("http", "wasi:http/proxy@0.2.0", 8080)
}

#[test]
fn http_p3_example() -> anyhow::Result<()> {
    test_http_example("http-p3", "wasi:http/service@0.3.0", 8081)
}

fn test_http_example(name: &str, world: &str, port: u16) -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    fs_extra::copy_items(
        &[format!("./examples/{name}").as_str(), "./wit"],
        dir.path(),
        &CopyOptions::new(),
    )?;
    let path = dir.path().join(name);

    cargo::cargo_bin_cmd!("componentize-py")
        .current_dir(&path)
        .args([
            "-d",
            "../wit",
            "-w",
            world,
            "componentize",
            "app",
            "-o",
            "http.wasm",
        ])
        .assert()
        .success()
        .stdout("Component built successfully\n");

    let mut handle = std::process::Command::new("wasmtime")
        .current_dir(&path)
        .args([
            "serve",
            &format!("--addr=0.0.0.0:{port}"),
            "-Sp3,common",
            "-Wcomponent-model-async",
            "http.wasm",
        ])
        .spawn()?;

    let content = "’Twas brillig, and the slithy toves
        Did gyre and gimble in the wabe:
All mimsy were the borogoves,
        And the mome raths outgrabe.
";

    let client = reqwest::blocking::Client::new();

    let text = retry(|| {
        Ok(client
            .post(format!("http://127.0.0.1:{port}/echo"))
            .header("content-type", "text/plain")
            .body(content)
            .send()?
            .error_for_status()?
            .text()?)
    })?;
    assert!(text.ends_with(&content));

    let text = retry(|| {
        Ok(client
            .get(format!("http://127.0.0.1:{port}/hash-all"))
            .header("url", "https://webassembly.github.io/spec/core/")
            .header("url", "https://www.w3.org/groups/wg/wasm/")
            .header("url", "https://bytecodealliance.org/")
            .send()?
            .error_for_status()?
            .text()?)
    })?;
    assert!(text.contains("https://webassembly.github.io/spec/core/:"));
    assert!(text.contains("https://bytecodealliance.org/:"));
    assert!(text.contains("https://www.w3.org/groups/wg/wasm/:"));

    handle.kill()?;

    Ok(())
}

#[test]
fn matrix_math_example() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    fs_extra::copy_items(
        &["./examples/matrix-math", "./wit"],
        dir.path(),
        &CopyOptions::new(),
    )?;
    let path = dir.path().join("matrix-math");

    install_numpy(&path)?;

    cargo::cargo_bin_cmd!("componentize-py")
        .current_dir(&path)
        .args([
            "-d",
            "../wit",
            "-w",
            "matrix-math",
            "componentize",
            "app",
            "-o",
            "matrix-math.wasm",
        ])
        .assert()
        .success()
        .stdout("Component built successfully\n");

    Command::new("wasmtime")
        .current_dir(&path)
        .args([
            "run",
            "matrix-math.wasm",
            "[[1, 2], [4, 5], [6, 7]]",
            "[[1, 2, 3], [4, 5, 6]]",
        ])
        .assert()
        .success()
        .stdout("matrix_multiply received arguments [[1, 2], [4, 5], [6, 7]] and [[1, 2, 3], [4, 5, 6]]\n[[9, 12, 15], [24, 33, 42], [34, 47, 60]]\n");

    Ok(())
}

#[test]
fn sandbox_example() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    fs_extra::copy_items(&["./examples/sandbox"], dir.path(), &CopyOptions::new())?;
    let path = dir.path().join("sandbox");

    cargo::cargo_bin_cmd!("componentize-py")
        .current_dir(&path)
        .args([
            "-d",
            "sandbox.wit",
            "componentize",
            "--stub-wasi",
            "guest",
            "-o",
            "sandbox.wasm",
        ])
        .assert()
        .success()
        .stdout("Component built successfully\n");

    Command::new("python3")
        .current_dir(&path)
        .args(["-m", "venv", ".venv"])
        .assert()
        .success();

    Command::new(venv_path(&path).join("pip"))
        .current_dir(&path)
        .args(["install", "wasmtime==48.0.0"])
        .assert()
        .success();

    Command::new(venv_path(&path).join("python"))
        .current_dir(&path)
        .args(["host.py", "2 + 2"])
        .assert()
        .success()
        .stdout(predicate::str::contains("result: 4"));

    Ok(())
}

#[test]
fn tcp_example() -> anyhow::Result<()> {
    test_tcp_example("tcp", "wasi:cli/command@0.2.0")
}

#[test]
fn tcp_p3_example() -> anyhow::Result<()> {
    test_tcp_example("tcp-p3", "wasi:cli/command@0.3.0")
}

fn test_tcp_example(name: &str, world: &str) -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    fs_extra::copy_items(
        &[format!("./examples/{name}").as_str(), "./wit"],
        dir.path(),
        &CopyOptions::new(),
    )?;
    let path = dir.path().join(name);

    cargo::cargo_bin_cmd!("componentize-py")
        .current_dir(&path)
        .args([
            "-d",
            "../wit",
            "-w",
            world,
            "componentize",
            "app",
            "-o",
            "tcp.wasm",
        ])
        .assert()
        .success()
        .stdout("Component built successfully\n");

    let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    let port = listener.local_addr()?.port();

    let tcp_handle = std::process::Command::new("wasmtime")
        .current_dir(&path)
        .args([
            "run",
            "-Sp3,inherit-network",
            "-Wcomponent-model-async",
            "tcp.wasm",
            &format!("127.0.0.1:{port}"),
        ])
        .stdout(Stdio::piped())
        .spawn()?;

    let (mut stream, _) = listener.accept()?;

    let mut buffer = vec![0; 256];
    let count = stream.read(&mut buffer)?;
    assert_eq!(String::from_utf8_lossy(&buffer[..count]), "hello, world!");

    stream.write_all(b"hello")?;

    let output = tcp_handle.wait_with_output()?;

    assert_eq!(
        String::from_utf8_lossy(&output.stdout),
        "received: b'hello'\n"
    );

    assert!(output.status.success());

    Ok(())
}

fn retry<T>(mut func: impl FnMut() -> anyhow::Result<T>) -> anyhow::Result<T> {
    let times = 10;
    for i in 0..times {
        match func() {
            Ok(t) => {
                return Ok(t);
            }
            Err(err) => {
                if i == times - 1 {
                    return Err(err);
                } else {
                    sleep(Duration::from_millis(2_u64.pow(i) * 100));
                    continue;
                }
            }
        }
    }
    unreachable!()
}

fn venv_path(path: &Path) -> PathBuf {
    path.join(".venv")
        .join(if cfg!(windows) { "Scripts" } else { "bin" })
}

fn install_numpy(path: &Path) -> anyhow::Result<()> {
    let bytes = reqwest::blocking::get(
        "https://github.com/dicej/wasi-wheels/releases/download/v0.0.2/numpy-wasi.tar.gz",
    )?
    .error_for_status()?
    .bytes()?;

    Archive::new(GzDecoder::new(&bytes[..])).unpack(path)?;

    Ok(())
}

fn prepare_cli_world(dir: &Path, output: &str) -> anyhow::Result<String> {
    if !dir.join("wit").exists() {
        fs_extra::copy_items(&["./wit"], dir, &CopyOptions::new())?;
    }
    let assert = cargo::cargo_bin_cmd!("componentize-py")
        .current_dir(dir)
        .args([
            "-d",
            "wit",
            "-w",
            "wasi:cli/command@0.2.0",
            "prepare",
            output,
        ])
        .assert()
        .success();
    Ok(String::from_utf8(assert.get_output().stdout.clone())?
        .trim()
        .to_owned())
}

fn write_cli_app(dir: &Path, module: &str, prelude: &str, text: &str) -> anyhow::Result<PathBuf> {
    let app = dir.join(module);
    fs::create_dir_all(&app)?;
    fs::write(
        app.join(format!("{module}.py")),
        format!(
            "{prelude}from wit.exports.wasi.cli_v0_2 import run, Run\n\n\
             @run.guest\nclass Cli(Run):\n    def run(self) -> None:\n        print({text:?})\n"
        ),
    )?;
    Ok(app)
}

fn assemble_cmd(dir: &Path, module: &str, app: &Path, extra: &[&str]) -> Command {
    let mut command = cargo::cargo_bin_cmd!("componentize-py");
    command
        .current_dir(dir)
        .args(["assemble", "--prepared", "prepared"])
        .args(extra)
        .args([module, "-p"])
        .arg(format!("app={}", app.display()))
        .args(["-o", &format!("{module}.wasm")]);
    command
}

fn tree(dir: &Path) -> anyhow::Result<Vec<(PathBuf, Vec<u8>)>> {
    let mut files = Vec::new();
    for entry in fs::read_dir(dir)? {
        let path = entry?.path();
        if path.is_dir() {
            files.extend(tree(&path)?);
        } else {
            files.push((path.clone(), fs::read(&path)?));
        }
    }
    files.sort();
    Ok(files)
}

#[test]
fn prepared_assets_assemble_unrelated_apps() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let identity = prepare_cli_world(dir.path(), "prepared")?;
    assert_eq!(
        prepare_cli_world(dir.path(), "prepared-again")?,
        identity,
        "preparing the same WIT twice gives the same identity"
    );
    let before = tree(&dir.path().join("prepared"))?;

    for (module, text) in [("first", "first app"), ("second", "the second app")] {
        let app = write_cli_app(dir.path(), module, "", text)?;
        assemble_cmd(dir.path(), module, &app, &["--expect-identity", &identity])
            .assert()
            .success();

        Command::new("wasmtime")
            .current_dir(dir.path())
            .args(["run", &format!("{module}.wasm")])
            .assert()
            .success()
            .stdout(format!("{text}\n"));
    }

    assert!(
        before == tree(&dir.path().join("prepared"))?,
        "assembly does not change the prepared assets"
    );
    Ok(())
}

#[test]
fn assemble_rejects_mismatched_assets_before_imports() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    prepare_cli_world(dir.path(), "prepared")?;
    // Importing the app fails with a marker message.
    let app = write_cli_app(
        dir.path(),
        "marker",
        "raise RuntimeError('the app was imported')\n",
        "ok",
    )?;
    let imported = || predicate::str::contains("the app was imported");

    assemble_cmd(dir.path(), "marker", &app, &[])
        .assert()
        .failure()
        .stderr(imported());

    let blob = fs::read_dir(dir.path().join("prepared/blobs"))?
        .next()
        .unwrap()?
        .path();
    let original = fs::read(&blob)?;
    let mut changed = original.clone();
    changed[0] ^= 1;
    fs::write(&blob, &changed)?;
    assemble_cmd(dir.path(), "marker", &app, &[])
        .assert()
        .failure()
        .stderr(predicate::str::contains("does not match its digest").and(imported().not()));
    fs::write(&blob, &original)?;

    fs::write(dir.path().join("prepared/extra"), "")?;
    assemble_cmd(dir.path(), "marker", &app, &[])
        .assert()
        .failure()
        .stderr(predicate::str::contains("unexpected entry `extra`").and(imported().not()));
    fs::remove_file(dir.path().join("prepared/extra"))?;

    assemble_cmd(dir.path(), "marker", &app, &["--expect-identity", "0"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("not 0").and(imported().not()));
    Ok(())
}

#[test]
fn assemble_skips_its_output_in_the_build_digest() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    prepare_cli_world(dir.path(), "prepared")?;
    // The app prints a value that it draws from the build's entropy on import.
    let app = dir.path().join("entropy");
    fs::create_dir(&app)?;
    let source = "import random\n\nVALUE = random.random()\n\n\
                  from wit.exports.wasi.cli_v0_2 import run, Run\n\n\
                  @run.guest\nclass Cli(Run):\n    def run(self) -> None:\n        print(VALUE)\n";
    fs::write(app.join("entropy.py"), source)?;
    // With the default Python path and output, the output is in the app
    // directory from the second build on.
    let value = || -> anyhow::Result<String> {
        cargo::cargo_bin_cmd!("componentize-py")
            .current_dir(&app)
            .args(["assemble", "--prepared", "../prepared", "entropy"])
            .assert()
            .success();
        let run = Command::new("wasmtime")
            .current_dir(&app)
            .args(["run", "index.wasm"])
            .assert()
            .success();
        Ok(String::from_utf8(run.get_output().stdout.clone())?)
    };

    let first = value()?;
    assert_eq!(
        value()?,
        first,
        "a rebuild does not depend on the previous output"
    );

    fs::write(app.join("entropy.py"), format!("{source}# changed\n"))?;
    assert_ne!(value()?, first, "a changed source changes the entropy");
    Ok(())
}

#[test]
fn assemble_leaves_the_app_directory_unchanged() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    prepare_cli_world(dir.path(), "prepared")?;
    // Each write fails in the guest, which catches the error.
    let app = write_cli_app(
        dir.path(),
        "writer",
        "for path in ['/app/writer.py', '/app/created']:\n    \
         try:\n        open(path, 'a').close()\n    \
         except OSError:\n        pass\n    \
         else:\n        raise RuntimeError(f'wrote {path}')\n",
        "ok",
    )?;
    let before = tree(&app)?;

    assemble_cmd(dir.path(), "writer", &app, &[])
        .assert()
        .success();
    assert!(before == tree(&app)?, "assembly does not change the app");

    Command::new("wasmtime")
        .current_dir(dir.path())
        .args(["run", "writer.wasm"])
        .assert()
        .success()
        .stdout("ok\n");
    Ok(())
}

#[test]
fn assemble_rejects_apps_that_configure_wit() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    prepare_cli_world(dir.path(), "prepared")?;
    let app = write_cli_app(dir.path(), "configured", "", "ok")?;
    fs::create_dir(app.join("sdk"))?;
    fs::write(app.join("sdk/componentize-py.toml"), "")?;

    assemble_cmd(dir.path(), "configured", &app, &[])
        .assert()
        .failure()
        .stderr(predicate::str::contains("configures WIT bindings"));
    Ok(())
}
