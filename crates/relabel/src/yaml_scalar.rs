// Copyright 2026 The Prometheus Authors
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! `deserialize_with` helpers that read YAML scalars into boolean, integer, and float fields like
//! [`go.yaml.in/yaml/v2`](https://github.com/yaml/go-yaml/blob/v2.4.4/resolve.go), the decoder Prometheus loads
//! its config with. It follows YAML 1.1, while `serde_yaml` follows YAML 1.2.
//!
//! NOTE: `serde_yaml` passes quoted scalars, `!!str` scalars, and block scalars as strings. A YAML 1.1 form
//! such as `'yes'` or `"1_000"` is accepted in those styles, although Go rejects it. Strings like `"true"`
//! and `"500"` fail in both.

use std::fmt;
use std::marker::PhantomData;

use serde::de::{self, Unexpected, Visitor};
use serde::{Deserialize, Deserializer};

/// Integer types accepted by the config scalar reader.
pub trait ConfigInt: TryFrom<i128> {
    /// Truncates `v` toward zero. The `u64` and `i64` casts clamp at both ends.
    /// Go's result out of range depends on the platform.
    /// Values above the integer maximum rounded to `f64`, NaN, and results outside narrower types fail.
    fn from_float(v: f64) -> Option<Self>;
}

macro_rules! impl_config_int {
    ($($int:ty => $wide:ty),+) => {$(
        impl ConfigInt for $int {
            fn from_float(v: f64) -> Option<Self> {
                // Go checks the upper bound before casting. Rust's `as` saturates at the bounds.
                if v <= <$wide>::MAX as f64 {
                    Self::try_from(v as $wide).ok()
                } else {
                    None
                }
            }
        }
    )+};
}

impl_config_int!(u16 => i64, i32 => i64, i64 => i64, u64 => u64);

/// Reads a `bool`, including `yes`, `no`, `on`, `off`, `y`, and `n`.
pub fn deserialize_bool<'de, D: Deserializer<'de>>(deserializer: D) -> Result<bool, D::Error> {
    deserializer.deserialize_any(BoolVisitor)
}

/// Reads an `Option<bool>` with the values of [`deserialize_bool`]. Null is `None`.
pub fn deserialize_opt_bool<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<bool>, D::Error> {
    #[derive(Deserialize)]
    struct Scalar(#[serde(deserialize_with = "deserialize_bool")] bool);

    Ok(Option::deserialize(deserializer)?.map(|Scalar(v)| v))
}

/// Reads an integer, including floats, which are truncated, `_` separators, and `0` octal prefixes.
pub fn deserialize_int<'de, D: Deserializer<'de>, T: ConfigInt>(
    deserializer: D,
) -> Result<T, D::Error> {
    deserializer.deserialize_any(IntVisitor(PhantomData))
}

/// Reads an optional integer with the values of [`deserialize_int`]. Null is `None`.
pub fn deserialize_opt_int<'de, D: Deserializer<'de>, T: ConfigInt>(
    deserializer: D,
) -> Result<Option<T>, D::Error> {
    #[derive(Deserialize)]
    struct Scalar<T: ConfigInt>(
        #[serde(deserialize_with = "deserialize_int", bound = "T: ConfigInt")] T,
    );

    Ok(Option::deserialize(deserializer)?.map(|Scalar(v)| v))
}

/// Reads an `f64`, including integers, `_` separators, and `0` octal prefixes.
pub fn deserialize_float<'de, D: Deserializer<'de>>(deserializer: D) -> Result<f64, D::Error> {
    deserializer.deserialize_any(FloatVisitor)
}

struct BoolVisitor;

impl Visitor<'_> for BoolVisitor {
    type Value = bool;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a boolean")
    }

    fn visit_bool<E: de::Error>(self, v: bool) -> Result<bool, E> {
        Ok(v)
    }

    fn visit_str<E: de::Error>(self, v: &str) -> Result<bool, E> {
        match v {
            "y" | "Y" | "yes" | "Yes" | "YES" | "on" | "On" | "ON" => Ok(true),
            "n" | "N" | "no" | "No" | "NO" | "off" | "Off" | "OFF" => Ok(false),
            _ => Err(E::invalid_type(Unexpected::Str(v), &self)),
        }
    }
}

struct IntVisitor<T>(PhantomData<T>);

impl<T: ConfigInt> IntVisitor<T> {
    fn int<E: de::Error>(self, v: impl Into<i128>, unexpected: Unexpected<'_>) -> Result<T, E> {
        T::try_from(v.into()).map_err(|_| E::invalid_value(unexpected, &self))
    }
}

impl<T: ConfigInt> Visitor<'_> for IntVisitor<T> {
    type Value = T;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(std::any::type_name::<T>())
    }

    fn visit_i64<E: de::Error>(self, v: i64) -> Result<T, E> {
        self.int(v, Unexpected::Signed(v))
    }

    fn visit_u64<E: de::Error>(self, v: u64) -> Result<T, E> {
        self.int(v, Unexpected::Unsigned(v))
    }

    fn visit_f64<E: de::Error>(self, v: f64) -> Result<T, E> {
        T::from_float(v).ok_or_else(|| E::invalid_value(Unexpected::Float(v), &self))
    }

    fn visit_str<E: de::Error>(self, v: &str) -> Result<T, E> {
        match parse_yaml11_number(v) {
            Some(Number::Int(int)) => self.int(int, Unexpected::Str(v)),
            Some(Number::Float(float)) => {
                T::from_float(float).ok_or_else(|| E::invalid_value(Unexpected::Str(v), &self))
            }
            None => Err(E::invalid_type(Unexpected::Str(v), &self)),
        }
    }
}

struct FloatVisitor;

impl Visitor<'_> for FloatVisitor {
    type Value = f64;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("f64")
    }

    fn visit_i64<E: de::Error>(self, v: i64) -> Result<f64, E> {
        Ok(v as f64)
    }

    fn visit_u64<E: de::Error>(self, v: u64) -> Result<f64, E> {
        Ok(v as f64)
    }

    fn visit_f64<E: de::Error>(self, v: f64) -> Result<f64, E> {
        Ok(v)
    }

    fn visit_str<E: de::Error>(self, v: &str) -> Result<f64, E> {
        match parse_yaml11_number(v) {
            Some(Number::Int(int)) => Ok(int as f64),
            Some(Number::Float(float)) => Ok(float),
            None => Err(E::invalid_type(Unexpected::Str(v), &self)),
        }
    }
}

enum Number {
    Int(i128),
    Float(f64),
}

/// Parses the numbers that are plain integers or floats in `yaml/v2` and strings in `serde_yaml`: those with `_`
/// separators, an uppercase base prefix, or a leading zero. Returns `None` for all other strings.
fn parse_yaml11_number(s: &str) -> Option<Number> {
    if !s.starts_with(|c: char| c.is_ascii_digit() || matches!(c, '+' | '-' | '.')) {
        return None;
    }
    // Go passes dot-leading scalars to ParseFloat with the underscores still in place.
    if s.starts_with('.')
        && (s.ends_with('_')
            || s.as_bytes()
                .windows(3)
                .any(|w| w[1] == b'_' && !(w[0].is_ascii_digit() && w[2].is_ascii_digit())))
    {
        return None;
    }
    let plain = s.replace('_', "");
    let unsigned = plain.strip_prefix(['+', '-']).unwrap_or(&plain);
    let octal = unsigned.len() > 1
        && unsigned.starts_with('0')
        && unsigned.bytes().all(|b| b.is_ascii_digit());
    let (radix, digits) = match unsigned.get(..2) {
        Some("0x" | "0X") => (16, &unsigned[2..]),
        Some("0o" | "0O") => (8, &unsigned[2..]),
        Some("0b" | "0B") => (2, &unsigned[2..]),
        _ if octal => (8, unsigned),
        _ => (10, unsigned),
    };
    let uppercase_prefix = matches!(unsigned.get(..2), Some("0X" | "0O" | "0B"));
    if plain.len() == s.len() && !uppercase_prefix && !octal {
        return None;
    }
    // `from_str_radix` accepts a `+` of its own.
    if !digits.starts_with('+')
        && let Ok(v) = u64::from_str_radix(digits, radix)
    {
        let v = i128::from(v);
        return Some(Number::Int(if plain.starts_with('-') { -v } else { v }));
    }
    // `f64::from_str` also accepts `inf` and `nan`, and returns infinity for a number out of range.
    let float = plain.parse::<f64>().ok()?;
    float.is_finite().then_some(Number::Float(float))
}

#[cfg(test)]
mod tests {
    use serde::de::DeserializeOwned;

    use super::*;

    #[derive(Debug, Deserialize)]
    struct Bool {
        #[serde(deserialize_with = "deserialize_bool")]
        v: bool,
    }

    #[derive(Debug, Deserialize)]
    struct OptBool {
        #[serde(default, deserialize_with = "deserialize_opt_bool")]
        v: Option<bool>,
    }

    #[derive(Debug, Deserialize)]
    struct Int<T: ConfigInt> {
        #[serde(deserialize_with = "deserialize_int", bound = "T: ConfigInt")]
        v: T,
    }

    #[derive(Debug, Deserialize)]
    struct OptInt {
        #[serde(default, deserialize_with = "deserialize_opt_int")]
        v: Option<i64>,
    }

    #[derive(Debug, Deserialize)]
    struct Float {
        #[serde(deserialize_with = "deserialize_float")]
        v: f64,
    }

    // Goes through `serde_yaml::Value`, like `config::load` in `prometheus-scrape-manager`.
    fn read<T: DeserializeOwned>(scalar: &str) -> Result<T, String> {
        let value: serde_yaml::Value =
            serde_yaml::from_str(&format!("v: {scalar}")).map_err(|e| e.to_string())?;
        serde_yaml::from_value(value).map_err(|e| e.to_string())
    }

    #[test]
    fn bool_scalars_match_go() {
        for scalar in [
            "y", "Y", "yes", "Yes", "YES", "true", "True", "TRUE", "on", "On", "ON",
        ] {
            assert_eq!(read::<Bool>(scalar).map(|b| b.v), Ok(true), "{scalar}");
            assert_eq!(
                read::<OptBool>(scalar).map(|b| b.v),
                Ok(Some(true)),
                "{scalar}"
            );
        }
        for scalar in [
            "n", "N", "no", "No", "NO", "false", "False", "FALSE", "off", "Off", "OFF",
        ] {
            assert_eq!(read::<Bool>(scalar).map(|b| b.v), Ok(false), "{scalar}");
            assert_eq!(
                read::<OptBool>(scalar).map(|b| b.v),
                Ok(Some(false)),
                "{scalar}"
            );
        }
        for scalar in [
            "yEs", "tRue", "1", "0", "1.0", "t", "f", "enabled", "\"true\"", "'false'", "[]", "{}",
        ] {
            assert!(read::<Bool>(scalar).is_err(), "{scalar}");
            assert!(read::<OptBool>(scalar).is_err(), "{scalar}");
        }
    }

    #[test]
    fn null_is_none_for_optional_fields_only() {
        assert_eq!(read::<OptBool>("~").map(|b| b.v), Ok(None));
        assert_eq!(read::<OptInt>("~").map(|i| i.v), Ok(None));
        assert_eq!(serde_yaml::from_str::<OptInt>("{}").unwrap().v, None);
        assert!(read::<Bool>("~").is_err());
        assert!(read::<Int<u64>>("~").is_err());
    }

    /// Scalar decoding for Prometheus v0.315.1's `sample_limit` (`uint`) and `max_exemplars` (`int64`),
    /// before config validation.
    #[test]
    fn int_scalars_match_go() {
        const MAX: u64 = u64::MAX;
        let cases: &[(&str, Option<u64>, Option<i64>)] = &[
            ("500", Some(500), Some(500)),
            ("+500", Some(500), Some(500)),
            ("5e+2", Some(500), Some(500)),
            ("5e2", Some(500), Some(500)),
            ("5E2", Some(500), Some(500)),
            ("500.0", Some(500), Some(500)),
            ("1.", Some(1), Some(1)),
            ("1.5", Some(1), Some(1)),
            (".5", Some(0), Some(0)),
            (".5_0", Some(0), Some(0)),
            ("._5", None, None),
            (".5_", None, None),
            ("1e-1", Some(0), Some(0)),
            ("-0.5", Some(0), Some(0)),
            ("-1", None, Some(-1)),
            ("1_000", Some(1000), Some(1000)),
            ("+1_000", Some(1000), Some(1000)),
            ("-1_000", None, Some(-1000)),
            ("1_0.5", Some(10), Some(10)),
            ("1_0e+2", Some(1000), Some(1000)),
            ("1_0e-1", Some(1), Some(1)),
            ("1__0", Some(10), Some(10)),
            ("1_", Some(1), Some(1)),
            ("_1", None, None),
            ("0x1F", Some(31), Some(31)),
            ("0X1F", Some(31), Some(31)),
            ("0x_1F", Some(31), Some(31)),
            ("-0X1F", None, Some(-31)),
            ("0o17", Some(15), Some(15)),
            ("0O17", Some(15), Some(15)),
            ("010", Some(8), Some(8)),
            ("0_10", Some(8), Some(8)),
            ("-010", None, Some(-8)),
            ("08", Some(8), Some(8)),
            ("09.5", Some(9), Some(9)),
            ("0b101", Some(5), Some(5)),
            ("0B101", Some(5), Some(5)),
            ("0b1_0", Some(2), Some(2)),
            ("18446744073709551615", Some(MAX), None),
            ("18_446_744_073_709_551_615", Some(MAX), None),
            ("9223372036854775807", Some(i64::MAX as u64), Some(i64::MAX)),
            ("9223372036854775808", Some(1 << 63), None),
            ("1e19", Some(10_000_000_000_000_000_000), None),
            ("1e20", None, None),
            ("99_999_999_999_999_999_999_999", None, None),
            (".inf", None, None),
            (".nan", None, None),
            ("1e400", None, None),
            ("1_0e400", None, None),
            ("2001-01-01", None, None),
            ("12:30", None, None),
            ("\"500\"", None, None),
            ("'0'", None, None),
            ("'5'", None, None),
            ("'09.5'", None, None),
            ("0777", Some(511), Some(511)),
            ("00", Some(0), Some(0)),
            ("0_8", Some(8), Some(8)),
            ("0b1_0.1", None, None),
            ("+", None, None),
            ("'0x1F'", None, None),
            ("'5e2'", None, None),
            ("true", None, None),
            ("yes", None, None),
            ("1k", None, None),
            ("1_k", None, None),
            ("0x1p4", None, None),
            ("0x1_p4", None, None),
            ("0X", None, None),
            ("0X+1", None, None),
            ("--1", None, None),
            ("+-1", None, None),
            ("+-1_0", None, None),
            ("+_inf", None, None),
            ("-_inf", None, None),
            ("-_nan", None, None),
            ("1_0 ", Some(10), Some(10)),
            ("'1_0 0'", None, None),
            ("\"\"", None, None),
            // These pairs match Go on arm64 only. The signed result differs on amd64 for
            // `9223372036854775807.0` (max_exemplars). The other differences are unsigned.
            ("-1.5", Some(0), Some(-1)),
            ("-1e19", Some(0), Some(i64::MIN)),
            ("-.inf", Some(0), Some(i64::MIN)),
            ("9223372036854775807.0", Some(1 << 63), Some(i64::MAX)),
            ("18_446_744_073_709_551_616", Some(MAX), None),
        ];
        for &(scalar, unsigned, signed) in cases {
            assert_eq!(
                read::<Int<u64>>(scalar).ok().map(|i| i.v),
                unsigned,
                "u64 {scalar}"
            );
            assert_eq!(
                read::<Int<i64>>(scalar).ok().map(|i| i.v),
                signed,
                "i64 {scalar}"
            );
            assert_eq!(
                read::<OptInt>(scalar).ok().map(|i| i.v),
                signed.map(Some),
                "{scalar}"
            );
        }
    }

    #[test]
    fn float_scalars_match_go() {
        for (scalar, expected) in [
            ("500", 500.0),
            ("-500", -500.0),
            ("1.5", 1.5),
            ("1e-1", 0.1),
            ("1_000", 1000.0),
            ("010", 8.0),
            ("0X1F", 31.0),
            ("1_0.5", 10.5),
            (".5_0", 0.5),
            (".inf", f64::INFINITY),
            ("-.inf", f64::NEG_INFINITY),
        ] {
            assert_eq!(read::<Float>(scalar).unwrap().v, expected, "{scalar}");
        }
        assert!(read::<Float>(".nan").unwrap().v.is_nan());
        for scalar in [
            "._5", ".5_", "'1.5'", "yes", "true", "-_inf", "1_0e400", "~",
        ] {
            assert!(read::<Float>(scalar).is_err(), "{scalar}");
        }
    }

    #[test]
    fn i32_rejects_values_out_of_range() {
        assert_eq!(read::<Int<i32>>("2_147_483_647.9").unwrap().v, i32::MAX);
        assert_eq!(read::<Int<i32>>("-2147483648").unwrap().v, i32::MIN);
        for scalar in [
            "2147483648",
            "2_147_483_648",
            "2147483648.0",
            "-2147483649.0",
            "1e30",
        ] {
            assert!(read::<Int<i32>>(scalar).is_err(), "{scalar}");
        }
    }

    // Go rejects these string scalars. See the module docs.
    #[test]
    fn quoted_yaml11_forms_are_accepted() {
        assert!(read::<Bool>("'yes'").unwrap().v);
        assert_eq!(read::<Int<u64>>("\"1_000\"").unwrap().v, 1000);
        assert_eq!(read::<Float>("!!str 1_000").unwrap().v, 1000.0);
        assert_eq!(read::<Int<u64>>("|-\n  1_000\n").unwrap().v, 1000);
    }

    #[test]
    fn errors_name_the_value_and_the_expected_type() {
        assert_eq!(
            read::<Bool>("maybe").unwrap_err(),
            "invalid type: string \"maybe\", expected a boolean"
        );
        assert_eq!(
            read::<Int<u64>>("-1").unwrap_err(),
            "invalid value: integer `-1`, expected u64"
        );
        assert_eq!(
            read::<Int<u64>>("1k").unwrap_err(),
            "invalid type: string \"1k\", expected u64"
        );
    }
}
