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

//! Prometheus and OpenMetrics wire exposition format decoders.

#[cfg(feature = "arrow")]
pub mod arrow;
#[cfg(feature = "dto")]
pub mod dto;
pub mod format;
// Layer 0 parser implementations remain crate-internal.
#[allow(dead_code, unused_imports)]
// NOTE: These items are `pub` so `__bench` can re-export them, and stay unreachable without it.
#[cfg_attr(not(feature = "__bench"), allow(unreachable_pub))]
pub(crate) mod parse;
pub mod protobuf;
pub mod samples;

/// Parser access for `benches/parse.rs`, which cannot reach the crate-internal `parse` module.
/// Not a stable API.
#[cfg(feature = "__bench")]
#[doc(hidden)]
pub mod __bench {
    pub use crate::parse::{
        Entry, LabelsBuffer, OpenMetrics2Parser, OpenMetricsParser, Parser, PromParser,
        ProtobufParser,
    };
}
