#![deny(warnings)]
// Without the embedded runtime the crate only reads and assembles prepared
// assets, so the code that prepares them is unused.
#![cfg_attr(not(feature = "embedded-runtime"), allow(dead_code, unused_imports))]

use {
    anyhow::{Context, Error, Result, anyhow, bail, ensure},
    async_trait::async_trait,
    bytes::Bytes,
    futures::future::FutureExt,
    indexmap::{IndexMap, IndexSet},
    serde::{Deserialize, Serialize},
    sha2::{Digest as _, Sha256},
    std::{
        borrow::Cow,
        collections::{HashMap, HashSet},
        fs,
        io::Cursor,
        iter,
        ops::Deref,
        path::{Path, PathBuf},
        str,
    },
    tar::Archive,
    wasmtime::{
        Config, Engine, Store,
        component::{Component, Instance, Linker, ResourceTable, ResourceType},
    },
    zstd::Decoder,
};

#[cfg(feature = "embedded-runtime")]
use {
    summary::{Locations, Summary},
    wasm_encoder::{CustomSection, Section as _},
    wit_component::metadata,
    wit_dylib::DylibOpts,
    wit_parser::{
        CloneMaps, FunctionKind, Package, PackageId, PackageName, Resolve, Stability, TypeDefKind,
        World, WorldId, WorldItem, WorldKey,
    },
};

use wasmtime_wasi::{Deterministic, FsPerms, WasiCtxBuilder};

#[cfg(feature = "embedded-runtime")]
use wasmtime_wasi::{
    WasiCtx, WasiCtxView, WasiView,
    p2::pipe::{MemoryInputPipe, MemoryOutputPipe},
};

#[cfg(feature = "embedded-runtime")]
pub mod command;
mod link;
mod prelink;
pub mod prepared;
#[cfg(all(feature = "pyo3", feature = "embedded-runtime"))]
mod python;
#[cfg(feature = "embedded-runtime")]
mod registry;
#[cfg(feature = "embedded-runtime")]
mod stubwasi;
#[cfg(feature = "embedded-runtime")]
mod summary;
#[cfg(all(test, feature = "embedded-runtime"))]
mod test;
#[cfg(feature = "embedded-runtime")]
mod util;

const DEBUG_PYTHON_BINDINGS: bool = false;

/// Default bindings module name, overridable via `--bindings-module`.
static DEFAULT_BINDINGS_MODULE: &str = "wit";

wasmtime::component::bindgen!({
    path: "wit",
    world: "init",
    exports: { default: async },
    additional_derives: [serde::Serialize, serde::Deserialize],
});

pub use {component_init_transform::Invoker, exports::exports::Symbols};

#[cfg(feature = "embedded-runtime")]
pub struct Ctx {
    wasi: WasiCtx,
    table: ResourceTable,
}

#[cfg(feature = "embedded-runtime")]
impl WasiView for Ctx {
    fn ctx(&mut self) -> WasiCtxView<'_> {
        WasiCtxView {
            ctx: &mut self.wasi,
            table: &mut self.table,
        }
    }
}

/// The clock seen during pre-initialization.  It starts at the Unix epoch and
/// advances one microsecond each time it is read, so nothing the application
/// saves depends on when it was built, and code waiting for time to pass still
/// finishes.
#[derive(Default)]
struct BuildClock(std::sync::atomic::AtomicU64);

impl BuildClock {
    fn tick(&self) -> u64 {
        self.0.fetch_add(1000, std::sync::atomic::Ordering::Relaxed)
    }
}

impl wasmtime_wasi::HostWallClock for BuildClock {
    fn resolution(&self) -> std::time::Duration {
        std::time::Duration::from_micros(1)
    }

    fn now(&self) -> std::time::Duration {
        std::time::Duration::from_nanos(self.tick())
    }
}

impl wasmtime_wasi::HostMonotonicClock for BuildClock {
    fn resolution(&self) -> u64 {
        1000
    }

    fn now(&self) -> u64 {
        self.tick()
    }
}

/// Sets the access and modification times of `path` and everything under it
/// to the Unix epoch.
fn set_build_mtimes(path: &Path) -> Result<()> {
    if path.is_dir() {
        for entry in fs::read_dir(path)? {
            set_build_mtimes(&entry?.path())?;
        }
    }
    // `FileTime::zero` is the platform epoch, which Windows cannot set.
    let epoch = filetime::FileTime::from_unix_time(0, 0);
    // Newer `filetime` releases deprecate this in favor of `std::fs::set_times`,
    // which does not set the times of directories on every platform.
    #[allow(deprecated)]
    filetime::set_file_times(path, epoch, epoch).with_context(|| path.display().to_string())
}

#[derive(Clone)]
pub struct Library {
    name: String,
    module: Vec<u8>,
    dl_openable: bool,
}

#[derive(Deserialize)]
struct RawComponentizePyConfig {
    bindings: Option<String>,
    wit_directory: Option<String>,
    #[serde(default)]
    import_interface_names: HashMap<String, String>,
    #[serde(default)]
    export_interface_names: HashMap<String, String>,
    full_names: Option<bool>,
}

#[derive(Debug)]
struct ComponentizePyConfig {
    bindings: Option<PathBuf>,
    wit_directory: Option<PathBuf>,
    import_interface_names: HashMap<String, String>,
    export_interface_names: HashMap<String, String>,
}

impl TryFrom<(&Path, RawComponentizePyConfig)> for ComponentizePyConfig {
    type Error = Error;

    fn try_from((path, raw): (&Path, RawComponentizePyConfig)) -> Result<Self> {
        warn_full_names_deprecated(raw.full_names, Some(path));

        let base = path.canonicalize()?;
        let convert = |p| {
            // Ensure this is a relative path under `base`:
            let p = base.join(p);
            let p = p.canonicalize().with_context(|| p.display().to_string())?;
            ensure!(p.starts_with(&base));
            Ok(p)
        };

        Ok(Self {
            bindings: raw.bindings.map(convert).transpose()?,
            wit_directory: raw.wit_directory.map(convert).transpose()?,
            import_interface_names: raw.import_interface_names,
            export_interface_names: raw.export_interface_names,
        })
    }
}

#[derive(Debug)]
pub struct ConfigContext<T> {
    module: String,
    root: PathBuf,
    path: PathBuf,
    config: T,
}

struct MyInvoker<T: 'static> {
    store: Store<T>,
    instance: Instance,
}

#[async_trait]
impl<T: Send + 'static> Invoker for MyInvoker<T> {
    async fn call_s32(&mut self, function: &str) -> Result<i32> {
        let func = self
            .instance
            .get_typed_func::<(), (i32,)>(&mut self.store, function)?;
        Ok(func.call_async(&mut self.store, ()).await?.0)
    }

    async fn call_s64(&mut self, function: &str) -> Result<i64> {
        let func = self
            .instance
            .get_typed_func::<(), (i64,)>(&mut self.store, function)?;
        Ok(func.call_async(&mut self.store, ()).await?.0)
    }

    async fn call_f32(&mut self, function: &str) -> Result<f32> {
        let func = self
            .instance
            .get_typed_func::<(), (f32,)>(&mut self.store, function)?;
        Ok(func.call_async(&mut self.store, ()).await?.0)
    }

    async fn call_f64(&mut self, function: &str) -> Result<f64> {
        let func = self
            .instance
            .get_typed_func::<(), (f64,)>(&mut self.store, function)?;
        Ok(func.call_async(&mut self.store, ()).await?.0)
    }

    async fn call_list_u8(&mut self, function: &str) -> Result<Vec<u8>> {
        let func = self
            .instance
            .get_typed_func::<(), (Vec<u8>,)>(&mut self.store, function)?;
        Ok(func.call_async(&mut self.store, ()).await?.0)
    }
}

#[cfg(feature = "embedded-runtime")]
pub struct BindingsGenerator<'a> {
    pub wit_paths: &'a [&'a Path],
    pub worlds: &'a [&'a str],
    pub features: &'a [&'a str],
    pub all_features: bool,
    pub bindings_module: Option<&'a str>,
    pub output_dir: &'a Path,
    pub import_interface_names: &'a HashMap<&'a str, &'a str>,
    pub export_interface_names: &'a HashMap<&'a str, &'a str>,
    pub registry_config: Option<&'a Path>,
    pub default_registries: bool,
    /// Write into `output_dir` even if the bindings module directory exists.
    pub allow_existing: bool,
}

#[cfg(feature = "embedded-runtime")]
impl BindingsGenerator<'_> {
    pub async fn generate(&self) -> Result<()> {
        // Here we parse the specified WIT paths and resolve the specified
        // worlds, then union them together and generate stub code for the
        // unioned world.
        //
        // Note that this code is not meant to be run; every import raises a
        // `NotImplementedError`.  This is only meant for use by e.g. IDEs, type
        // checkers, and document generators.  The real code (i.e. the code
        // which is actually hooked up to real component imports and exports)
        // will be generated on-the-fly by `ComponentGenerator::componentize`.
        //
        // Note that, unlike in `ComponentGenerator::componentize`, we make no
        // attempt to discover or use `componentize-py.toml` files here; we only
        // use the paths in `self.wit_paths` and only output the generated code
        // to a single directory.

        let mut resolve = Resolve {
            all_features: self.all_features,
            features: parse_features(self.features),
            ..Default::default()
        };

        let mut packages = Vec::new();
        for &path in self.wit_paths {
            packages.push((path, resolve.push_path(path)?.0));
        }

        if packages.is_empty()
            && (Path::new("wit").exists()
                || !self
                    .worlds
                    .iter()
                    .any(|world| registry::is_qualified_world_reference(world)))
        {
            // If no WIT directory was provided as a parameter, use ./wit by default.
            packages.push((Path::new("wit"), resolve.push_path("wit")?.0));
        }

        let worlds = registry::resolve_requested_worlds(
            &mut resolve,
            &packages,
            self.worlds,
            self.registry_config,
            self.default_registries,
        )
        .await?
        .into_iter()
        .collect::<IndexSet<_>>();
        let world = match &worlds.iter().copied().collect::<Vec<_>>()[..] {
            [] => select_world(&resolve, None, &packages)?,
            &[world] => world,
            worlds => union_world(&mut resolve, "union", worlds, &mut CloneMaps::default())?,
        };

        let import_function_indexes = &HashMap::new();
        let export_function_indexes = &HashMap::new();
        let stream_and_future_indexes = &HashMap::new();
        let summary = Summary::try_new(
            &resolve,
            &iter::once(world).collect(),
            self.import_interface_names,
            self.export_interface_names,
            import_function_indexes,
            export_function_indexes,
            stream_and_future_indexes,
        )?;
        let bindings_module = self.bindings_module.unwrap_or(DEFAULT_BINDINGS_MODULE);
        validate_bindings_module(bindings_module)?;
        let world_dir = self.output_dir.join(bindings_module.replace('.', "/"));
        // Writing into an existing directory can leave bindings from a previous
        // run behind, so make the caller opt in rather than deleting anything.
        ensure!(
            self.allow_existing || !world_dir.exists(),
            "{} already exists; remove it, or pass `--allow-existing` to write into it \
             (bindings from a previous run are not removed)",
            world_dir.display()
        );
        fs::create_dir_all(&world_dir)?;
        create_module_ancestors(self.output_dir, bindings_module)?;
        let mut locations = Locations::default();
        summary.generate_code(&world_dir, world, bindings_module, &mut locations, true)?;
        let helper_module_paths = summary.helper_module_paths(&locations);

        let mut archive = Archive::new(Decoder::new(Cursor::new(include_bytes!(concat!(
            env!("OUT_DIR"),
            "/bundled.tar.zst"
        ))))?);

        // Leave anything else in the output dir alone (e.g. the app itself)
        for entry in archive.entries()? {
            let mut entry = entry?;
            let relative = entry.path()?.into_owned();
            ensure!(
                relative
                    .components()
                    .all(|c| matches!(c, std::path::Component::Normal(_))),
                "invalid path in bundled archive: {}",
                relative.display()
            );
            let path = self.output_dir.join(relative);
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent)?;
            }
            entry.unpack(&path)?;
            if path.is_file() {
                resolve_helper_placeholders(&path, &helper_module_paths)?;
            }
        }

        Ok(())
    }
}

/// Warn about the deprecated `full_names` option (CLI, TOML, or Python API).
pub(crate) fn warn_full_names_deprecated(full_names: Option<bool>, source: Option<&Path>) {
    if full_names == Some(true) {
        let source = source
            .map(|path| format!(" in {}", path.display()))
            .unwrap_or_default();
        eprintln!(
            "warning: `full_names`{source} is deprecated and has no effect; fully-qualified \
             module names are always used"
        );
    }
}

#[cfg(feature = "embedded-runtime")]
/// Resolve the deprecated `world_module` spelling of `bindings_module`, warning
/// about it and about `full_names`.
pub(crate) fn resolve_deprecated(
    bindings_module: Option<String>,
    world_module: Option<String>,
    full_names: Option<bool>,
    quiet: bool,
) -> Result<Option<String>> {
    if !quiet {
        warn_full_names_deprecated(full_names, None);
        if world_module.is_some() {
            eprintln!("warning: `world_module` is deprecated; use `bindings_module`");
        }
    }
    ensure!(
        !(bindings_module.is_some() && world_module.is_some()),
        "`bindings_module` and its deprecated spelling `world_module` are mutually exclusive"
    );

    Ok(bindings_module.or(world_module))
}

#[cfg(feature = "embedded-runtime")]
/// Reject `--bindings-module` values which are not importable Python paths.
fn validate_bindings_module(module: &str) -> Result<()> {
    if module
        .split('.')
        .all(|c| summary::is_python_identifier(c) && !summary::is_python_keyword(c))
    {
        Ok(())
    } else {
        bail!("`{module}` is not a valid Python module path")
    }
}

#[cfg(feature = "embedded-runtime")]
/// Make each ancestor of a dotted bindings module a regular package.
fn create_module_ancestors(root: &Path, module: &str) -> Result<()> {
    let components = module.split('.').collect::<Vec<_>>();
    let mut dir = root.to_owned();
    for component in &components[..components.len() - 1] {
        dir = dir.join(component);
        fs::create_dir_all(&dir)?;
        let init = dir.join("__init__.py");
        if !init.exists() {
            fs::write(init, "")?;
        }
    }

    Ok(())
}

#[cfg(feature = "embedded-runtime")]
/// Replace each helper placeholder with the module path generated for it; an
/// unimported interface has no entry and keeps its placeholder.
fn resolve_helper_placeholders(path: &Path, replacements: &[(&str, String)]) -> Result<()> {
    if path.is_dir() {
        for entry in fs::read_dir(path)? {
            resolve_helper_placeholders(&entry?.path(), replacements)?;
        }
    } else {
        // Skip binary files, and leave files without a placeholder untouched.
        let bytes = fs::read(path)?;
        if let Ok(text) = str::from_utf8(&bytes)
            && let Some(replaced) = replacements
                .iter()
                .filter(|(placeholder, _)| text.contains(placeholder))
                .fold(None, |replaced: Option<String>, (placeholder, module)| {
                    Some(
                        replaced
                            .unwrap_or_else(|| text.to_owned())
                            .replace(placeholder, module),
                    )
                })
        {
            fs::write(path, replaced)?;
        }
    }

    Ok(())
}

#[cfg(feature = "embedded-runtime")]
pub type AddToLinker<'a> = Option<&'a dyn Fn(&mut Linker<Ctx>) -> Result<()>>;

#[cfg(feature = "embedded-runtime")]
pub struct ComponentGenerator<'a> {
    pub wit_paths: &'a [&'a Path],
    pub worlds: &'a [&'a str],
    pub features: &'a [&'a str],
    pub all_features: bool,
    pub bindings_module: Option<&'a str>,
    pub python_path: &'a [&'a str],
    pub module_worlds: &'a [(&'a str, &'a [&'a str])],
    pub app_name: &'a str,
    pub output_path: &'a Path,
    pub add_to_linker: AddToLinker<'a>,
    pub stub_wasi: bool,
    /// Size in bytes of the linear-memory stack shared by C code, which
    /// CPython's recursion guard measures.  `None` keeps the linker default.
    pub stack_size: Option<u32>,
    pub import_interface_names: &'a HashMap<&'a str, &'a str>,
    pub export_interface_names: &'a HashMap<&'a str, &'a str>,
    pub intersect_world: Option<&'a str>,
    pub registry_config: Option<&'a Path>,
    pub default_registries: bool,
}

#[cfg(feature = "embedded-runtime")]
impl ComponentGenerator<'_> {
    pub async fn generate(&self) -> Result<()> {
        let bound = self.bind().await?;

        let component = link::link_libraries(
            &bound.libraries,
            &prelink::embedded_adapter()?,
            self.stack_size,
        )?;

        let stubbed_component = if self.stub_wasi {
            stubwasi::link_stub_modules(bound.libraries, self.stack_size)?
        } else {
            None
        };

        let mut preopens = vec![
            Preopen::new(bound.standard_library.path(), "python"),
            Preopen::new(bound.helper_utils.path(), "bundled"),
        ];
        let mut python_path = Vec::new();
        for (index, path) in bound.python_path.iter().enumerate() {
            preopens.push(Preopen::new(Path::new(path), &index.to_string()));
            python_path.push(format!("/{index}"));
        }
        for (mounts, world_dir) in &bound.world_dir_mounts {
            for mount in mounts {
                if DEBUG_PYTHON_BINDINGS {
                    eprintln!(
                        "world dir path: {}; mount: {mount}",
                        world_dir.path().display()
                    );
                }
                preopens.push(Preopen::new(world_dir.path(), mount));
            }
        }

        // The output's directory is created before the digest, so that a build
        // that creates it does not change the next build's digest.
        if let Some(parent) = self.output_path.parent() {
            fs::create_dir_all(parent)?;
        }

        let plan = InitPlan::new(
            self.app_name,
            bound.symbols,
            bound.stubs,
            self.stub_wasi,
            preopens,
            &python_path,
            BuildEntropy::for_inputs(
                &component,
                self.app_name,
                &bound.python_path.iter().map(Path::new).collect::<Vec<_>>(),
                Some(self.output_path),
            )?,
        );

        let component = initialize(
            &component,
            stubbed_component
                .as_ref()
                .map(|(component, map)| (component.deref(), map as &dyn Fn(u32) -> u32)),
            &plan,
            &default_engine()?,
            self.add_to_linker,
        )
        .await?;

        if DEBUG_PYTHON_BINDINGS {
            // Prevent temporary directories from being deleted:
            std::mem::forget(bound.world_dir_mounts);
        }

        fs::write(self.output_path, component)?;

        Ok(())
    }

    /// Resolves the WIT inputs, generates the Wasm and Python bindings, and
    /// collects the libraries to link, without linking or initializing.
    async fn bind(&self) -> Result<Bound> {
        ensure!(
            cfg!(feature = "embedded-runtime"),
            "componentize-py was built without the `embedded-runtime` feature, so it can \
             only assemble prepared assets"
        );

        // This is a _big_ function.  Here's an overview of what it does.
        //
        // Our goal here is to collect one or more WIT paths, parse them, and
        // resolve one or more WIT worlds, then generate a component that
        // targets the union of those worlds.
        //
        // What complicates this process is that some of the WIT paths my have
        // been specified explicitly via `self.wit_paths`, but some of them will
        // be implicitly added as we traverse `self.python_path` and discover
        // any `componentize-py.toml` files.  A Python module containing such a
        // file may use it specify its own WIT path as well is where to place
        // the generated code for any worlds which have been resolved in that
        // WIT path.  In this case we say the Python module "covers" or "owns"
        // those worlds. Therefore, while the output component will target the
        // union of all the worlds, the code generated for that unioned world
        // may be spread across multiple modules according to which modules
        // "cover" which parts of the unioned world.
        //
        // Note that, when a given Python module "covers" a set of worlds, it
        // may contain its own, pregenerated bindings for use by IDEs,
        // type-checkers, and document generators.  Those bindings will be
        // ignored here and replaced by code we generate on-the-fly and which is
        // hooked up to the native Wasm imports and exports we'll be
        // synthesizing.
        //
        // In a nutshell, our job here is to not only create a component which
        // targets the union of the specified worlds, but to generate code and
        // place it into one or more modules as directed by the configuration
        // settings specified in `self` and any `componentize-py.toml` files
        // discovered.
        //
        // Once we've done that, there's one final step: pre-initialize the
        // component.  This involves running the top level script specified by
        // `self.app_name` in a controled environment where it has access to all
        // the directories in `self.python_path` plus directories containing any
        // generated code produced earlier.  Assuming this step succeeds, we'll
        // snapshot the result and emit the snapshot as the final output.

        // Remove non-existent elements from `python_path` so we don't choke on them
        // later:
        let python_path = &self
            .python_path
            .iter()
            .filter_map(|&s| Path::new(s).exists().then_some(s))
            .collect::<Vec<_>>();

        let embedded_python_standard_lib = prelink::embedded_python_standard_library()?;
        let embedded_helper_utils = prelink::embedded_helper_utils()?;

        let (configs, libraries) = prelink::search_for_libraries_and_configs(
            python_path,
            self.module_worlds,
            self.worlds,
        )?;

        let mut union_number = 0;
        let mut next_union_name = move || {
            let name = format!("union{union_number}");
            union_number += 1;
            name
        };

        let import_interface_names = self
            .import_interface_names
            .iter()
            .map(|(a, b)| (*a, *b))
            .chain(configs.iter().flat_map(|(_, (config, _))| {
                config
                    .config
                    .import_interface_names
                    .iter()
                    .map(|(a, b)| (a.as_str(), b.as_str()))
            }))
            .collect();

        let export_interface_names = self
            .export_interface_names
            .iter()
            .map(|(a, b)| (*a, *b))
            .chain(configs.iter().flat_map(|(_, (config, _))| {
                config
                    .config
                    .export_interface_names
                    .iter()
                    .map(|(a, b)| (a.as_str(), b.as_str()))
            }))
            .collect();

        let features = parse_features(self.features);

        let mut resolve = Resolve {
            all_features: self.all_features,
            features: features.clone(),
            ..Default::default()
        };

        let mut packages = Vec::new();

        let configs = configs
            .iter()
            .map(|(module, &(ref config, worlds))| {
                Ok((
                    module,
                    if let Some(path) = config.config.wit_directory.as_deref() {
                        // The list of worlds we have here includes all the
                        // worlds which might possibly be covered by this
                        // particular Python module, but not all of them
                        // necessarily _are_ covered by it.  Here we filter the
                        // list by creating a `Resolve` which _only_ includes
                        // the path specified in this module's
                        // `componentize-py.toml` file and looking up the world
                        // there.  If there's a match, we'll keep it; otherwise,
                        // we toss it out and assume it will be (or has been)
                        // covered elsewhere.

                        let mut tmp = Resolve {
                            all_features: self.all_features,
                            features: features.clone(),
                            ..Default::default()
                        };

                        let package = tmp.push_path(path)?.0;

                        let worlds = worlds
                            .iter()
                            .filter_map(|world| {
                                select_world(&tmp, Some(world), &[(path, package)]).ok()
                            })
                            .collect::<Vec<_>>();

                        let remap = resolve.merge(tmp)?;

                        packages.push((path, remap.packages[package.index()]));

                        let worlds = worlds
                            .into_iter()
                            .map(|v| remap.worlds[v.index()].unwrap())
                            .collect();

                        (config, worlds)
                    } else {
                        (config, Vec::new())
                    },
                ))
            })
            .collect::<Result<IndexMap<_, _>>>()?;

        for path in self.wit_paths {
            packages.push((path, resolve.push_path(path)?.0));
        }

        let registry_worlds = self
            .worlds
            .iter()
            .copied()
            .chain(self.intersect_world)
            .collect::<Vec<_>>();

        if packages.is_empty()
            && (Path::new("wit").exists()
                || !registry_worlds
                    .iter()
                    .any(|world| registry::is_qualified_world_reference(world)))
        {
            // If no WIT directory was provided as a parameter and none were
            // referenced by Python packages, use ./wit by default.
            packages.push((Path::new("wit"), resolve.push_path("wit")?.0));
        }

        let default_world =
            if self.worlds.is_empty() && configs.values().all(|(_, worlds)| worlds.is_empty()) {
                Some(select_world(&resolve, None, &packages)?)
            } else {
                None
            };

        let registry_world_ids = registry::resolve_requested_worlds(
            &mut resolve,
            &packages,
            &registry_worlds,
            self.registry_config,
            self.default_registries,
        )
        .await?;

        let worlds = registry_world_ids[..self.worlds.len()]
            .iter()
            .copied()
            .collect::<IndexSet<_>>();

        let intersector = if self.intersect_world.is_some() {
            let intersector = *registry_world_ids.last().unwrap();

            for &world in &worlds {
                intersect_world(&mut resolve, intersector, world);
            }

            for (_, worlds) in configs.values() {
                for &world in worlds {
                    intersect_world(&mut resolve, intersector, world);
                }
            }

            Some(intersector)
        } else {
            None
        };

        let mut all_worlds = worlds
            .iter()
            .copied()
            .chain(
                configs
                    .values()
                    .flat_map(|(_, worlds)| worlds.iter().copied()),
            )
            .collect::<IndexSet<_>>();

        if all_worlds.is_empty() {
            // No worlds specified; pick the default one, if available:
            let world = default_world.expect("the local default world was selected above");

            if let Some(intersector) = intersector {
                intersect_world(&mut resolve, intersector, world);
            }

            all_worlds.insert(world);
        }

        // Now that we've parsed all known WIT files and resolved all relevant
        // worlds, we collect them all into a single world, unioning them
        // together if there's more than one.
        //
        // This unified world represents the target world of the component we're
        // creating, but note that, because parts of that world may be covered
        // by dependencies, we may need to split code generation across several
        // Python modules, so we still need to keep track of the original list
        // of worlds and which modules they belong to.

        let mut clone_maps = CloneMaps::default();

        let mut unioned = |resolve: &mut _, worlds: &[_]| {
            anyhow::Ok(match worlds {
                [] => None,
                &[world] => Some(world),
                worlds => Some(union_world(
                    resolve,
                    &next_union_name(),
                    worlds,
                    &mut clone_maps,
                )?),
            })
        };

        let world = unioned(
            &mut resolve,
            &all_worlds.iter().copied().collect::<Vec<_>>(),
        )?
        .unwrap();

        // Determine which worlds are covered by which Python modules and, for
        // each module, union the ones covered by the module into a single
        // world.

        let mut worlds_to_generate = all_worlds.clone();

        let configs = configs
            .iter()
            .map(|(module, (config, worlds))| {
                // If a `bindings` config is specified for this module, we will
                // generate code for these worlds separately, so remove them
                // from `worlds_to_generate`.
                if config.config.bindings.is_some() {
                    worlds_to_generate = worlds_to_generate
                        .difference(&worlds.iter().copied().collect::<IndexSet<_>>())
                        .copied()
                        .collect();
                }

                let world = unioned(&mut resolve, worlds)?;

                Ok((module, (config, world)))
            })
            .collect::<Result<IndexMap<_, _>>>()?;

        // Here we union together any worlds not covered by any of the Python
        // modules above.  We'll generate code for this world in its own,
        // synthesized module.

        let world_to_generate = unioned(
            &mut resolve,
            &worlds_to_generate.into_iter().collect::<Vec<_>>(),
        )?;

        // Extract relevant metadata from the `Resolve` into a `Summary` instance,
        // which we'll use to generate Wasm- and Python-level bindings.

        let (mut bindings, metadata) = wit_dylib::create_with_metadata(
            &resolve,
            world,
            Some(&mut DylibOpts {
                stack_pointer: wit_dylib::StackPointer::Global,
                interpreter: Some("libcomponentize_py_runtime.so".into()),
                async_: Default::default(),
            }),
        );

        CustomSection {
            name: Cow::Borrowed("component-type:componentize-py-union"),
            data: Cow::Owned(metadata::encode(
                &resolve,
                world,
                wit_component::StringEncoding::UTF8,
                None,
            )?),
        }
        .append_to(&mut bindings);

        let imported_function_indexes = metadata
            .import_funcs
            .iter()
            .enumerate()
            .map(|(index, func)| ((func.interface.as_deref(), func.name.as_str()), index))
            .collect();

        let exported_function_indexes = metadata
            .export_funcs
            .iter()
            .enumerate()
            .map(|(index, func)| ((func.interface.as_deref(), func.name.as_str()), index))
            .collect();

        let mut reverse_cloned_types = HashMap::new();
        for (&original, &clone) in clone_maps.types() {
            assert!(reverse_cloned_types.insert(clone, original).is_none());
        }

        let original = |ty| {
            if let Some(&original) = reverse_cloned_types.get(&ty) {
                original
            } else {
                ty
            }
        };

        let stream_and_future_indexes = metadata
            .streams
            .iter()
            .enumerate()
            .map(|(index, stream)| (original(stream.id), index))
            .chain(
                metadata
                    .futures
                    .iter()
                    .enumerate()
                    .map(|(index, future)| (original(future.id), index)),
            )
            .collect();

        let summary = Summary::try_new(
            &resolve,
            &all_worlds,
            &import_interface_names,
            &export_interface_names,
            &imported_function_indexes,
            &exported_function_indexes,
            &stream_and_future_indexes,
        )?;

        let need_async = summary.need_async();

        // Now that we know whether to use the sync or async version of
        // `libcomponentize_py_runtime.so`, update `libraries` accordingly.
        //
        // Note that we have two separate versions because older runtimes don't
        // understand the new async ABI, so we only use the async version if it's
        // actually needed.
        let mut libraries = libraries
            .into_iter()
            .filter_map(|library| match (need_async, library.name.as_str()) {
                (true, "libcomponentize_py_runtime_sync.so")
                | (false, "libcomponentize_py_runtime_async.so") => None,
                (true, "libcomponentize_py_runtime_async.so")
                | (false, "libcomponentize_py_runtime_sync.so") => Some(Library {
                    name: "libcomponentize_py_runtime.so".into(),
                    ..library
                }),
                _ => Some(library),
            })
            .collect::<Vec<_>>();

        libraries.push(Library {
            name: "libcomponentize_py_bindings.so".into(),
            module: bindings,
            dl_openable: false,
        });

        // For each Python module with a `componentize-py.toml` file that
        // specifies where generated bindings for that package should be placed,
        // generate the bindings and place them as indicated.

        let mut world_dir_mounts = Vec::new();
        let mut locations = Locations::default();

        for (config, world, binding_path) in configs.values().filter_map(|&(ref config, world)| {
            Some((config, world?, config.config.bindings.as_deref()?))
        }) {
            let paths = python_path
                .iter()
                .enumerate()
                .map(|(index, dir)| {
                    let dir = Path::new(dir).canonicalize()?;
                    Ok(if config.root == dir {
                        config
                            .path
                            .join(binding_path)
                            .strip_prefix(dir)
                            .ok()
                            .map(|p| (index, p.to_str().unwrap().replace('\\', "/")))
                    } else {
                        None
                    })
                })
                .filter_map(Result::transpose)
                .collect::<Result<Vec<_>>>()?;

            let binding_module = paths.first().unwrap().1.replace('/', ".");
            validate_bindings_module(&binding_module)
                .with_context(|| format!("in `bindings` for {}", config.path.display()))?;

            let world_dir = tempfile::tempdir()?;

            summary.generate_code(
                world_dir.path(),
                world,
                &binding_module,
                &mut locations,
                false,
            )?;

            world_dir_mounts.push((
                paths
                    .iter()
                    .map(|(index, p)| format!("{index}/{p}"))
                    .collect(),
                world_dir,
            ));
        }

        // Here we generate code for any worlds not covered by any of the Python
        // modules we visited above.
        let module = self.bindings_module.unwrap_or(DEFAULT_BINDINGS_MODULE);
        validate_bindings_module(module)?;
        if let Some(world) = world_to_generate {
            let world_dir = tempfile::tempdir()?;
            let module_path = world_dir.path().join(module.replace('.', "/"));
            fs::create_dir_all(&module_path)?;
            create_module_ancestors(world_dir.path(), module)?;
            summary.generate_code(&module_path, world, module, &mut locations, false)?;
            world_dir_mounts.push((vec!["world".to_owned()], world_dir));
        };

        // One shared mount, but each interface has exactly one owning module.
        resolve_helper_placeholders(
            embedded_helper_utils.path(),
            &summary.helper_module_paths(&locations),
        )?;

        // The guest's import system records directory modification times, so
        // give the directories created for this build a fixed time.
        for dir in [
            embedded_python_standard_lib.path(),
            embedded_helper_utils.path(),
        ]
        .into_iter()
        .chain(world_dir_mounts.iter().map(|(_, dir)| dir.path()))
        {
            set_build_mtimes(dir)?;
        }

        // Generate a `Symbols` object containing metadata to be passed to the
        // pre-init function.  The runtime library will use this to look up types
        // and functions that will later be referenced by the generated Wasm code.
        let symbols = summary.collect_symbols(&locations, &metadata, &clone_maps);

        Ok(Bound {
            python_path: python_path.iter().map(|&path| path.to_owned()).collect(),
            standard_library: embedded_python_standard_lib,
            helper_utils: embedded_helper_utils,
            world_dir_mounts,
            libraries,
            symbols,
            stubs: import_stubs(&resolve, &all_worlds),
        })
    }
}

#[cfg(feature = "embedded-runtime")]
/// The owned result of processing the WIT inputs for one build.
struct Bound {
    python_path: Vec<String>,
    standard_library: tempfile::TempDir,
    helper_utils: tempfile::TempDir,
    world_dir_mounts: Vec<(Vec<String>, tempfile::TempDir)>,
    libraries: Vec<Library>,
    symbols: Symbols,
    stubs: Vec<ImportStub>,
}

/// An import of the target world that pre-initialization satisfies with a
/// trapping stub.  Imports of WASIp2 CLI interfaces are not stubbed; the
/// initializer supplies them.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportStub {
    /// The interface name, or `None` for a world-level import.
    pub interface: Option<String>,
    pub name: String,
    pub kind: ImportStubKind,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ImportStubKind {
    Function { is_async: bool },
    Resource,
}

#[cfg(feature = "embedded-runtime")]
fn import_stubs(resolve: &Resolve, worlds: &IndexSet<WorldId>) -> Vec<ImportStub> {
    let function = |interface: Option<&String>, name: &String, kind: &FunctionKind| ImportStub {
        interface: interface.cloned(),
        name: name.clone(),
        kind: ImportStubKind::Function {
            is_async: kind.is_async(),
        },
    };
    let resource = |interface: Option<&String>, name: &str| ImportStub {
        interface: interface.cloned(),
        name: name.to_owned(),
        kind: ImportStubKind::Resource,
    };

    let mut stubs = Vec::new();
    for &world in worlds {
        for (key, item) in &resolve.worlds[world].imports {
            match item {
                WorldItem::Interface { id, .. } => {
                    let interface_name = match key {
                        WorldKey::Name(name) => name.clone(),
                        WorldKey::Interface(interface) => resolve.id_of(*interface).unwrap(),
                    };
                    if is_wasip2_cli(&interface_name) {
                        continue;
                    }

                    let interface = &resolve.interfaces[*id];
                    for (function_name, f) in &interface.functions {
                        stubs.push(function(Some(&interface_name), function_name, &f.kind));
                    }

                    for (type_name, id) in interface.types.iter() {
                        if let TypeDefKind::Resource = &resolve.types[*id].kind {
                            stubs.push(resource(Some(&interface_name), type_name));
                        }
                    }
                }
                WorldItem::Function(f) => stubs.push(function(None, &f.name, &f.kind)),
                WorldItem::Type { id, .. } => {
                    let ty = &resolve.types[*id];
                    if let TypeDefKind::Resource = &ty.kind {
                        stubs.push(resource(None, ty.name.as_ref().unwrap()));
                    }
                }
            }
        }
    }
    stubs
}

/// A host directory that pre-initialization makes visible to the guest.
#[derive(Clone, Debug)]
pub struct Preopen {
    pub host: PathBuf,
    /// The guest path, without a leading `/`.
    pub guest: String,
}

impl Preopen {
    fn new(host: &Path, guest: &str) -> Self {
        Self {
            host: host.to_owned(),
            guest: guest.to_owned(),
        }
    }
}

/// Entropy for pre-initialization, derived from the build inputs so that
/// identical inputs produce identical output.
///
/// Pre-initialization saves everything the application computes into the
/// component, so it must not read host entropy.  The runtime reseeds `random`
/// from the host before the first export call.
#[derive(Clone, Debug)]
pub struct BuildEntropy {
    /// The value of `PYTHONHASHSEED`.
    pub hash_seed: u32,
    /// The bytes that `wasi:random` returns, in order, for both the secure and
    /// insecure sources.
    pub random_bytes: Vec<u8>,
    /// The value of `wasi:random/insecure-seed`.
    pub insecure_seed: u128,
}

impl BuildEntropy {
    /// Derives the entropy from the linked component, the application name
    /// and the files of the application's Python path entries, so that
    /// applications built from the same prepared assets get different values.
    /// `output`, the path that the build writes the component to, is not an
    /// input even when it is in a Python path entry.
    pub fn for_inputs(
        component: &[u8],
        app_name: &str,
        python_path: &[impl AsRef<Path>],
        output: Option<&Path>,
    ) -> Result<Self> {
        let digest = build_digest(component, app_name, python_path, output)?;
        Ok(Self {
            hash_seed: u32::from_le_bytes(digest[..4].try_into().unwrap()),
            random_bytes: (0u32..1024)
                .flat_map(|counter| {
                    Sha256::new()
                        .chain_update(digest)
                        .chain_update(counter.to_le_bytes())
                        .finalize()
                })
                .collect(),
            insecure_seed: u128::from_le_bytes(digest[..16].try_into().unwrap()),
        })
    }
}

/// Everything an initializer needs to pre-initialize a linked component.
///
/// An initializer instantiates the instrumented component with WASIp2, these
/// environment variables and preopens, the entropy in `entropy`, wall and
/// monotonic clocks that start at zero and advance one microsecond per read,
/// an empty stdin, and a trapping stub for each entry of `stubs`;
/// [`InitPlan::wasi_builder`] configures all but the stdin and the stubs.  It
/// then calls `componentize-py:init/exports#init` with `app_name`, `symbols`
/// and `stub_wasi`.
#[derive(Clone, Debug)]
pub struct InitPlan {
    pub app_name: String,
    pub symbols: Symbols,
    pub stubs: Vec<ImportStub>,
    pub stub_wasi: bool,
    pub env: Vec<(String, String)>,
    pub preopens: Vec<Preopen>,
    pub entropy: BuildEntropy,
}

/// The WIT world of the runtime's initialization export.
const INIT_WIT: &str = include_str!("../wit/init.wit");

impl InitPlan {
    fn new(
        app_name: &str,
        symbols: Symbols,
        stubs: Vec<ImportStub>,
        stub_wasi: bool,
        preopens: Vec<Preopen>,
        python_path: &[String],
        entropy: BuildEntropy,
    ) -> Self {
        let python_path = iter::once("/python")
            .chain(iter::once("/world"))
            .chain(python_path.iter().map(String::as_str))
            .chain(iter::once("/bundled"))
            .collect::<Vec<_>>()
            .join(":");
        let env = [
            ("PYTHONHASHSEED", entropy.hash_seed.to_string()),
            // Writing bytecode would change the source directories during the
            // build and record the time of the write.
            ("PYTHONDONTWRITEBYTECODE", "1".to_owned()),
            ("PYTHONUNBUFFERED", "1".to_owned()),
            ("PYTHONHOME", "/python".to_owned()),
            ("PYTHONPATH", python_path),
        ]
        .into_iter()
        .map(|(key, value)| (key.to_owned(), value))
        .collect();

        Self {
            app_name: app_name.to_owned(),
            symbols,
            stubs,
            stub_wasi,
            env,
            preopens,
            entropy,
        }
    }

    /// Returns a WASI context builder with the plan's environment variables,
    /// read-only preopens and entropy, and the build clocks.  The caller sets
    /// stdin, stdout and stderr, and may add environment variables.
    ///
    /// Initialization cannot change the directories it reads: a write to a
    /// preopen fails in the guest, and the guest can catch the error.
    pub fn wasi_builder(&self) -> Result<WasiCtxBuilder> {
        let mut wasi = WasiCtxBuilder::new();
        wasi.secure_random(Deterministic::new(self.entropy.random_bytes.clone()))
            .insecure_random(Deterministic::new(self.entropy.random_bytes.clone()))
            .insecure_random_seed(self.entropy.insecure_seed)
            .wall_clock(BuildClock::default())
            .monotonic_clock(BuildClock::default());
        for (key, value) in &self.env {
            wasi.env(key, value);
        }
        for preopen in &self.preopens {
            wasi.preopened_dir(&preopen.host, &preopen.guest, FsPerms::ReadOnly)
                .map_err(|error| Error::from(error).context(preopen.host.display().to_string()))?;
        }
        Ok(wasi)
    }
}

/// Adds a trapping stub to `linker` for each import in `stubs`.
///
/// An initializer adds WASIp2 first, then these stubs.
pub fn add_trapping_stubs<T: 'static>(linker: &mut Linker<T>, stubs: &[ImportStub]) -> Result<()> {
    let mut by_interface = IndexMap::<_, Vec<_>>::new();
    for stub in stubs {
        by_interface
            .entry(stub.interface.as_deref())
            .or_default()
            .push(stub);
    }

    for (interface_name, stubs) in by_interface {
        let mut instance = if let Some(interface_name) = interface_name {
            match linker.instance(interface_name) {
                Ok(instance) => instance,
                Err(_) => continue,
            }
        } else {
            linker.root()
        };
        let qualified = |name: &str| match interface_name {
            Some(interface_name) => format!("{interface_name}#{name}"),
            None => name.to_owned(),
        };
        for stub in stubs {
            let message = format!("called trapping stub: {}", qualified(&stub.name));
            match stub.kind {
                ImportStubKind::Function { is_async: true } => {
                    instance.func_new_concurrent(&stub.name, move |_, _, _, _| {
                        let message = message.clone();
                        Box::pin(async move { Err(wasmtime::format_err!("{message}")) })
                    })
                }
                ImportStubKind::Function { is_async: false } => instance
                    .func_new(&stub.name, move |_, _, _, _| {
                        Err(wasmtime::format_err!("{message}"))
                    }),
                ImportStubKind::Resource => instance
                    .resource(&stub.name, ResourceType::host::<()>(), move |_, _| {
                        Err(wasmtime::format_err!("{message}"))
                    })
                    .map(drop),
            }?;
        }
    }

    Ok(())
}

/// The engine that `componentize` and `assemble` use.
pub fn default_engine() -> Result<Engine> {
    let mut config = Config::new();
    config.wasm_component_model(true);
    config.wasm_component_model_async(true);
    config.wasm_component_model_map(true);
    Ok(Engine::new(&config)?)
}

/// Pre-initializes `component` according to `plan`, with this crate's WASI
/// implementation on `engine`.
#[cfg(feature = "embedded-runtime")]
async fn initialize(
    component: &[u8],
    stubbed_component: component_init_transform::Stage2Map<'_>,
    plan: &InitPlan,
    engine: &Engine,
    add_to_linker: AddToLinker<'_>,
) -> Result<Vec<u8>> {
    let stdout = MemoryOutputPipe::new(10000);
    let stderr = MemoryOutputPipe::new(10000);

    let wasi = plan
        .wasi_builder()?
        .stdin(MemoryInputPipe::new(Bytes::new()))
        .stdout(stdout.clone())
        .stderr(stderr.clone())
        .build();

    let mut linker = Linker::new(engine);
    if let Some(add_to_linker) = add_to_linker {
        add_to_linker(&mut linker)?;
    } else {
        wasmtime_wasi::p2::add_to_linker_async(&mut linker)?;
        add_trapping_stubs(&mut linker, &plan.stubs)?;
    }

    let store = Store::new(
        engine,
        Ctx {
            wasi,
            table: ResourceTable::new(),
        },
    );

    initialize_component(component, stubbed_component, plan, store, linker)
        .await
        .with_context(move || {
            format!(
                "{}{}",
                String::from_utf8_lossy(&stdout.try_into_inner().unwrap()),
                String::from_utf8_lossy(&stderr.try_into_inner().unwrap())
            )
        })
}

/// Pre-initializes `component` according to `plan` with the caller's store
/// and linker, and returns the initialized component.
///
/// The store's engine must enable the component model, its async support and
/// its `map` type, as [`default_engine`] does.
/// The store must provide the WASI context that `plan` describes, and the
/// linker must provide WASIp2 and the plan's stubs; see [`InitPlan`] and
/// [`add_trapping_stubs`].
pub async fn initialize_component<T: Send + 'static>(
    component: &[u8],
    stubbed_component: component_init_transform::Stage2Map<'_>,
    plan: &InitPlan,
    mut store: Store<T>,
    linker: Linker<T>,
) -> Result<Vec<u8>> {
    let app_name = plan.app_name.clone();
    let symbols = plan.symbols.clone();
    let stub_wasi = plan.stub_wasi;
    component_init_transform::initialize_staged(component, stubbed_component, move |instrumented| {
        async move {
            let engine = store.engine().clone();
            let component = &Component::new(&engine, instrumented)?;
            let pre = InitPre::new(linker.instantiate_pre(component)?)?;
            let instance = pre.instance_pre.instantiate_async(&mut store).await?;
            let guest = pre.indices.interface0.load(&mut store, &instance)?;

            guest
                .call_init(&mut store, &app_name, &symbols, stub_wasi)
                .await?
                .map_err(|e| anyhow!("{e}"))?;

            Ok(Box::new(MyInvoker { store, instance }) as Box<dyn Invoker>)
        }
        .boxed()
    })
    .await
}

#[cfg(feature = "embedded-runtime")]
fn parse_features(features: &[&str]) -> IndexSet<String> {
    features
        .iter()
        .flat_map(|features| {
            features
                .split(',')
                .flat_map(|s| s.split_whitespace())
                .filter(|f| !f.is_empty())
        })
        .map(String::from)
        .collect()
}

#[cfg(feature = "embedded-runtime")]
fn available_worlds(resolve: &Resolve) -> Vec<String> {
    resolve
        .worlds
        .iter()
        .map(|(_, world)| {
            if let Some(package) = world.package {
                let package = &resolve.packages[package].name;
                let version = if let Some(version) = &package.version {
                    format!("@{version}")
                } else {
                    String::new()
                };
                let package_namespace = &package.namespace;
                let package_name = &package.name;
                let name = &world.name;
                format!("{package_namespace}:{package_name}/{name}{version}")
            } else {
                world.name.clone()
            }
        })
        .collect()
}

#[cfg(feature = "embedded-runtime")]
fn select_world(
    resolve: &Resolve,
    world: Option<&str>,
    packages: &[(&Path, PackageId)],
) -> Result<WorldId> {
    // First, try looking in the top-level packages
    resolve
        .select_world(&packages.iter().map(|&(_, v)| v).collect::<Vec<_>>(), world)
        .or_else(|_| {
            // That didn't work; now try _all_ known packages
            resolve
                .select_world(
                    &resolve.packages.iter().map(|(v, _)| v).collect::<Vec<_>>(),
                    world,
                )
                .with_context(|| {
                    let worlds = available_worlds(resolve);
                    let paths = packages.iter().map(|&(v, _)| v).collect::<Vec<_>>();
                    format!(
                        "Unable to resolve `{world:?}`.\n\
                         Available worlds: {worlds:#?}\n\
                         WIT paths: {paths:#?}"
                    )
                })
        })
}

#[cfg(feature = "embedded-runtime")]
fn union_world(
    resolve: &mut Resolve,
    name: &str,
    worlds: &[WorldId],
    clone_maps: &mut CloneMaps,
) -> Result<WorldId> {
    let union_package = resolve.packages.alloc(Package {
        name: PackageName {
            namespace: "componentize-py".into(),
            name: name.into(),
            version: None,
        },
        docs: Default::default(),
        interfaces: Default::default(),
        worlds: Default::default(),
    });

    let union_world = resolve.worlds.alloc(World {
        name: name.into(),
        imports: Default::default(),
        exports: Default::default(),
        package: Some(union_package),
        docs: Default::default(),
        stability: Stability::Unknown,
        includes: Default::default(),
        span: Default::default(),
    });

    resolve.packages[union_package]
        .worlds
        .insert(name.into(), union_world);

    for &world in worlds {
        resolve.merge_worlds(world, union_world, clone_maps)?;
    }

    Ok(union_world)
}

#[cfg(feature = "embedded-runtime")]
fn intersect_world(resolve: &mut Resolve, intersector: WorldId, world: WorldId) {
    let (imports_to_remove, exports_to_remove) = {
        let intersector = &resolve.worlds[intersector];
        let world = &resolve.worlds[world];

        // Note that we make no effort to check whether the world items
        // corresponding to the same keys found in `intersector` and `world`
        // actually match.  We only care about the keys in `intersector` and ignore
        // the items they map to.

        (
            world
                .imports
                .keys()
                .filter_map(|name| {
                    if intersector.imports.contains_key(name) {
                        None
                    } else {
                        Some(name.clone())
                    }
                })
                .collect::<HashSet<_>>(),
            world
                .exports
                .keys()
                .filter_map(|name| {
                    if intersector.exports.contains_key(name) {
                        None
                    } else {
                        Some(name.clone())
                    }
                })
                .collect::<HashSet<_>>(),
        )
    };

    let world = &mut resolve.worlds[world];
    world.imports.retain(|k, _| !imports_to_remove.contains(k));
    world.exports.retain(|k, _| !exports_to_remove.contains(k));
}

#[cfg(feature = "embedded-runtime")]
fn is_wasip2_cli(interface_name: &str) -> bool {
    (interface_name.starts_with("wasi:cli/")
        || interface_name.starts_with("wasi:clocks/")
        || interface_name.starts_with("wasi:random/")
        || interface_name.starts_with("wasi:io/")
        || interface_name.starts_with("wasi:filesystem/")
        || interface_name.starts_with("wasi:sockets/"))
        && interface_name.contains("@0.2.")
}

/// Returns the SHA-256 of the linked component, the application name and the
/// relative path and content of every file in each Python path entry, in
/// sorted order. A symbolic link counts as its target path, not as the content
/// it points to. The `output` component is not an input, so a component that
/// an earlier build wrote into a Python path entry does not change the digest.
fn build_digest(
    component: &[u8],
    app_name: &str,
    python_path: &[impl AsRef<Path>],
    output: Option<&Path>,
) -> Result<[u8; 32]> {
    fn update_tree(
        hasher: &mut Sha256,
        root: &Path,
        path: &Path,
        output: Option<&Path>,
    ) -> Result<()> {
        if Some(path) == output {
            return Ok(());
        }
        let relative = path
            .strip_prefix(root)?
            .to_string_lossy()
            .replace('\\', "/");
        hasher.update(relative.as_bytes());
        hasher.update([0]);
        let metadata = fs::symlink_metadata(path)?;
        if metadata.is_symlink() {
            hasher.update(b"l");
            hasher.update(fs::read_link(path)?.to_string_lossy().as_bytes());
            hasher.update([0]);
        } else if metadata.is_dir() {
            hasher.update(b"d");
            let mut entries = fs::read_dir(path)?
                .map(|entry| entry.map(|entry| entry.path()))
                .collect::<std::io::Result<Vec<_>>>()?;
            entries.sort();
            for entry in entries {
                update_tree(hasher, root, &entry, output)?;
            }
        } else {
            let content = fs::read(path)?;
            hasher.update(b"f");
            hasher.update((content.len() as u64).to_le_bytes());
            hasher.update(&content);
        }
        Ok(())
    }

    // The output need not exist yet, so only its directory is resolved.
    let output = match output.and_then(|output| Some((output.parent()?, output.file_name()?))) {
        Some((parent, name)) => {
            let parent = if parent.as_os_str().is_empty() {
                Path::new(".")
            } else {
                parent
            };
            fs::canonicalize(parent)
                .ok()
                .map(|parent| parent.join(name))
        }
        _ => None,
    };

    let mut hasher = Sha256::new();
    hasher.update(Sha256::digest(component));
    hasher.update(app_name.as_bytes());
    hasher.update([0]);
    for (index, entry) in python_path.iter().enumerate() {
        hasher.update((index as u64).to_le_bytes());
        let root = fs::canonicalize(entry.as_ref())?;
        update_tree(&mut hasher, &root, &root, output.as_deref())?;
    }
    Ok(hasher.finalize().into())
}
