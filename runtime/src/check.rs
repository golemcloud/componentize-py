//! Checks that a Python value can be lowered as a WIT type, and returns the
//! value to lower.
//!
//! The `Call` implementation lowers values with infallible methods, so a value
//! that does not match its WIT type would otherwise panic in the middle of
//! lowering. Checking the complete value first lets an import call raise a
//! Python exception before anything reaches the host, and lets an export report
//! which value is wrong.
//!
//! A conversion can run Python code, such as `__index__`, `__float__`,
//! `__bool__` or a property that a record field reads, and that code can return
//! another value or raise on the next call. The check therefore runs each such
//! conversion once and returns a value built from the results: numbers as
//! `int` or `float`, records from the record's constructor, and new tuples,
//! lists, dicts and payload wrappers. Lowering reads only that value, so it
//! lowers what the check accepted.

use {
    super::{
        ENUMS, ERR_CONSTRUCTOR, FLAGS, OK_CONSTRUCTOR, OPTIONS, RECORDS, RESULTS, SOME_CONSTRUCTOR,
        TUPLES, VARIANTS,
    },
    crate::bindings::exports::exports::OptionKind,
    num_bigint::BigUint,
    pyo3::{
        Bound, IntoPyObject, IntoPyObjectExt, PyAny, PyErr, PyResult, Python,
        exceptions::{PyOverflowError, PyTypeError, PyValueError},
        intern,
        types::{
            PyAnyMethods, PyBool, PyBytes, PyDict, PyDictMethods, PyFloat, PyInt, PyList,
            PyListMethods, PyString, PyStringMethods, PyTuple, PyTupleMethods, PyTypeMethods,
        },
    },
    wit_dylib_ffi::Type,
};

/// Checks `value` against `ty`, naming the value `path` in any error, and
/// returns the value to lower in its place.
pub fn check<'py>(
    py: Python<'py>,
    ty: Type,
    value: &Bound<'py, PyAny>,
    path: &mut String,
) -> PyResult<Bound<'py, PyAny>> {
    match ty {
        Type::U8 => int::<u8>(value, "u8", path),
        Type::U16 => int::<u16>(value, "u16", path),
        Type::U32 => int::<u32>(value, "u32", path),
        Type::U64 => int::<u64>(value, "u64", path),
        Type::S8 => int::<i8>(value, "s8", path),
        Type::S16 => int::<i16>(value, "s16", path),
        Type::S32 => int::<i32>(value, "s32", path),
        Type::S64 => int::<i64>(value, "s64", path),
        Type::Bool => {
            if value.is_exact_instance_of::<PyBool>() {
                Ok(value.clone())
            } else {
                Ok(PyBool::new(py, value.is_truthy()?).to_owned().into_any())
            }
        }
        Type::F32 | Type::F64 => number::<f64>(value, "float", "a float", path),
        Type::Char => {
            let s = value
                .cast::<PyString>()
                .map_err(|_| type_error("char (str of length 1)", value, path))?;
            if s.to_cow()?.chars().count() == 1 {
                Ok(value.clone())
            } else {
                Err(PyValueError::new_err(format!(
                    "{path}: expected char, got a str of length {}",
                    s.len()?
                )))
            }
        }
        Type::String => {
            let s = value
                .cast::<PyString>()
                .map_err(|_| type_error("str", value, path))?;
            // Lone surrogates cannot be encoded as UTF-8.
            s.to_str().map(|_| value.clone()).map_err(|error| {
                let wrapped = PyValueError::new_err(format!("{path}: {}", error.value(py)));
                wrapped.set_cause(py, Some(error));
                wrapped
            })
        }
        Type::ErrorContext => Ok(value.clone()),
        Type::Record(ty) => {
            let record = &RECORDS.get().unwrap()[ty.index()];
            let mut fields = Vec::with_capacity(record.fields.len());
            for (name, (_, field_ty)) in record.fields.iter().zip(ty.fields()) {
                let field = value
                    .getattr(name.as_str())
                    .map_err(|_| type_error(&format!("record `{}`", ty.name()), value, path))?;
                fields.push(nested(path, &format!(".{name}"), |path| {
                    check(py, field_ty, &field, path)
                })?);
            }
            record.constructor.bind(py).call1(PyTuple::new(py, fields)?)
        }
        Type::Own(_) | Type::Borrow(_) | Type::Future(_) | Type::Stream(_) => {
            // Exported resources accept any object; imported handles must still
            // be live.
            let is_import = match ty {
                Type::Own(ty) | Type::Borrow(ty) => ty.new().is_none(),
                _ => true,
            };
            if is_import {
                let handle = value
                    .getattr(intern!(py, "handle"))
                    .and_then(|handle| handle.extract::<u32>())
                    .map_err(|_| type_error("a resource handle", value, path))?;
                if handle == 0 {
                    return Err(PyValueError::new_err(format!(
                        "{path}: the handle was already moved or dropped"
                    )));
                }
            }
            // Lowering a handle moves it out of this object, so the object
            // itself is lowered.
            Ok(value.clone())
        }
        Type::Tuple(ty) => {
            let count = TUPLES.get().unwrap()[ty.index()].count;
            let tuple = value
                .cast::<PyTuple>()
                .map_err(|_| type_error(&format!("tuple of {count}"), value, path))?;
            if tuple.len() != count {
                return Err(PyValueError::new_err(format!(
                    "{path}: expected a tuple of {count}, got {}",
                    tuple.len()
                )));
            }
            let mut elements = Vec::with_capacity(count);
            for (index, element_ty) in ty.types().enumerate() {
                let element = tuple.get_item(index)?;
                elements.push(nested(path, &format!("[{index}]"), |path| {
                    check(py, element_ty, &element, path)
                })?);
            }
            Ok(PyTuple::new(py, elements)?.into_any())
        }
        Type::Variant(ty) => {
            let variant = &VARIANTS.get().unwrap()[ty.index()];
            let discriminant = variant
                .types_to_discriminants
                .bind(py)
                .get_item(value.get_type())?
                .ok_or_else(|| {
                    type_error(&format!("a case of variant `{}`", ty.name()), value, path)
                })?
                .extract::<usize>()?;
            let (case_name, case_ty) = ty.cases().nth(discriminant).unwrap();
            let case = &variant.cases[discriminant];
            match case_ty {
                Some(case_ty) if case.has_payload => {
                    let payload = value.getattr(intern!(py, "value"))?;
                    let payload = nested(path, &format!("<{case_name}>"), |path| {
                        check(py, case_ty, &payload, path)
                    })?;
                    case.constructor.bind(py).call1((payload,))
                }
                _ => Ok(value.clone()),
            }
        }
        Type::Flags(ty) => {
            let bits = value
                .getattr(intern!(py, "value"))
                .and_then(|bits| bits.extract::<BigUint>())
                .map_err(|_| type_error("flags", value, path))?;
            // The flags class rejects bits that name no flag.
            FLAGS.get().unwrap()[ty.index()]
                .constructor
                .bind(py)
                .call1((&bits,))
                .map_err(|_| {
                    PyValueError::new_err(format!(
                        "{path}: {bits} is not a value of flags `{}`",
                        ty.name()
                    ))
                })
        }
        Type::Enum(ty) => {
            let index = value
                .getattr(intern!(py, "value"))
                .and_then(|index| index.extract::<usize>())
                .map_err(|_| type_error(&format!("enum `{}`", ty.name()), value, path))?;
            if index < ty.names().len() {
                ENUMS.get().unwrap()[ty.index()]
                    .constructor
                    .bind(py)
                    .call1((index,))
            } else {
                Err(PyValueError::new_err(format!(
                    "{path}: {index} is not a case of enum `{}`",
                    ty.name()
                )))
            }
        }
        Type::Option(ty) => {
            if value.is_none() {
                return Ok(value.clone());
            }
            let kind = &OPTIONS.get().unwrap()[ty.index()];
            let payload = match kind {
                OptionKind::NonNesting => value.clone(),
                OptionKind::Nesting => value
                    .getattr(intern!(py, "value"))
                    .map_err(|_| type_error("None or Some", value, path))?,
            };
            let payload = nested(path, "?", |path| check(py, ty.ty(), &payload, path))?;
            match kind {
                OptionKind::NonNesting => Ok(payload),
                OptionKind::Nesting => SOME_CONSTRUCTOR.get().unwrap().bind(py).call1((payload,)),
            }
        }
        Type::Result(ty) => {
            let record = &RESULTS.get().unwrap()[ty.index()];
            let ok = OK_CONSTRUCTOR.get().unwrap().bind(py);
            let err = ERR_CONSTRUCTOR.get().unwrap().bind(py);
            let (name, constructor, payload_ty, has_payload) = if ok.eq(value.get_type())? {
                ("Ok", ok, ty.ok(), record.has_ok)
            } else if err.eq(value.get_type())? {
                ("Err", err, ty.err(), record.has_err)
            } else {
                return Err(type_error("Ok or Err", value, path));
            };
            match payload_ty {
                Some(payload_ty) if has_payload => {
                    let payload = value.getattr(intern!(py, "value"))?;
                    let payload = nested(path, &format!("<{name}>"), |path| {
                        check(py, payload_ty, &payload, path)
                    })?;
                    constructor.call1((payload,))
                }
                _ => Ok(value.clone()),
            }
        }
        Type::List(ty) => {
            let element_ty = ty.ty();
            if let Type::U8 | Type::S8 = element_ty {
                return value
                    .cast::<PyBytes>()
                    .map(|_| value.clone())
                    .map_err(|_| type_error("bytes", value, path));
            }
            let list = value
                .cast::<PyList>()
                .map_err(|_| type_error("list", value, path))?;
            elements(py, list, element_ty, path)
        }
        Type::FixedLengthList(ty) => {
            let list = value
                .cast::<PyList>()
                .map_err(|_| type_error(&format!("list of {}", ty.len()), value, path))?;
            if list.len() != ty.len() {
                return Err(PyValueError::new_err(format!(
                    "{path}: expected a list of {}, got {}",
                    ty.len(),
                    list.len()
                )));
            }
            elements(py, list, ty.ty(), path)
        }
        Type::Map(ty) => {
            let dict = value
                .cast::<PyDict>()
                .map_err(|_| type_error("dict", value, path))?;
            let checked = PyDict::new(py);
            for (key, item) in dict.iter() {
                let label = key.repr()?.to_string();
                let checked_key = nested(path, &format!("[{label}] key"), |path| {
                    check(py, ty.key_type(), &key, path)
                })?;
                let checked_item = nested(path, &format!("[{label}]"), |path| {
                    check(py, ty.value_type(), &item, path)
                })?;
                // Two keys that convert to one value would otherwise lower as
                // one entry.
                if checked.contains(&checked_key)? {
                    return Err(PyValueError::new_err(format!(
                        "{path}[{label}] key: another key also converts to {}",
                        repr(&checked_key)
                    )));
                }
                checked.set_item(checked_key, checked_item)?;
            }
            Ok(checked.into_any())
        }
        Type::Alias(ty) => check(py, ty.ty(), value, path),
    }
}

fn elements<'py>(
    py: Python<'py>,
    list: &Bound<'py, PyList>,
    ty: Type,
    path: &mut String,
) -> PyResult<Bound<'py, PyAny>> {
    let mut elements = Vec::with_capacity(list.len());
    for (index, element) in list.iter().enumerate() {
        elements.push(nested(path, &format!("[{index}]"), |path| {
            check(py, ty, &element, path)
        })?);
    }
    Ok(PyList::new(py, elements)?.into_any())
}

fn int<'py, T>(value: &Bound<'py, PyAny>, name: &str, path: &str) -> PyResult<Bound<'py, PyAny>>
where
    T: for<'a> pyo3::FromPyObject<'a, 'py> + IntoPyObject<'py>,
{
    number::<T>(value, name, name, path)
}

/// Accepts what the lowering accepts: the extraction goes through
/// `__index__` for integers and `__float__` for floats, so `numpy.int64` and
/// other number types are valid, and only the error is translated. Returns
/// the extracted number, so that the conversion runs once.
fn number<'py, T>(
    value: &Bound<'py, PyAny>,
    name: &str,
    range: &str,
    path: &str,
) -> PyResult<Bound<'py, PyAny>>
where
    T: for<'a> pyo3::FromPyObject<'a, 'py> + IntoPyObject<'py>,
{
    let number = value.extract::<T>().map_err(|error| {
        let error: PyErr = error.into();
        if error.is_instance_of::<PyOverflowError>(value.py()) {
            PyOverflowError::new_err(format!(
                "{path}: {} is out of range for {range}",
                repr(value)
            ))
        } else {
            type_error(name, value, path)
        }
    })?;
    // Converting a built-in `int` or `float` runs no Python code.
    if value.is_exact_instance_of::<PyInt>() || value.is_exact_instance_of::<PyFloat>() {
        Ok(value.clone())
    } else {
        number.into_bound_py_any(value.py())
    }
}

fn nested<R>(
    path: &mut String,
    suffix: &str,
    f: impl FnOnce(&mut String) -> PyResult<R>,
) -> PyResult<R> {
    let len = path.len();
    path.push_str(suffix);
    let result = f(path);
    path.truncate(len);
    result
}

fn type_error(expected: &str, value: &Bound<'_, PyAny>, path: &str) -> PyErr {
    let actual = value
        .get_type()
        .name()
        .map(|name| name.to_string())
        .unwrap_or_else(|_| "?".into());
    PyTypeError::new_err(format!("{path}: expected {expected}, got {actual}"))
}

fn repr(value: &Bound<'_, PyAny>) -> String {
    value
        .repr()
        .map(|repr| repr.to_string())
        .unwrap_or_else(|_| "?".into())
}
