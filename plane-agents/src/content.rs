// SPDX-License-Identifier: Apache-2.0
//! Content facts for request hooks and counters for incoming submissions. Retries and hook rewrites
//! never increment the counters.
use crate::ir::ContentFacts;
use busbar_plugin_sdk::fail::Fail;
use busbar_plugin_sdk::plane;
use busbar_plugin_sdk::typed::plane::{Items, MX_ADD, MX_COUNTER};
use busbar_plugin_sdk::typed::Describe;

use crate::wire::OutSink;

const MESSAGES: u32 = plane::FACT_KEY_FIRST;
const PARTS: u32 = plane::FACT_KEY_FIRST + 1;
/// The task id a session states once the agent holds its task (FACT_TEXT, declared under `task_id`, no label):
/// the plane's own fact, which core copies nowhere.
pub(crate) const TASK_ID: u32 = plane::FACT_KEY_FIRST + 2;
/// The projection key under which this plane states how many tools a request names (`D_PROJECT_KEY`).
pub(crate) const TOOL_COUNT_KEY: &str = "tool_count";

pub(crate) fn describe(d: &mut Describe<'_>) {
    d.project_key(TOOL_COUNT_KEY);
    for (key, name, counter, help) in [
        (
            MESSAGES,
            "message_count",
            "submitted_messages_total",
            "Messages in incoming agent submissions",
        ),
        (
            PARTS,
            "part_count",
            "submitted_parts_total",
            "Content parts in incoming agent submissions",
        ),
    ] {
        // Numeric fact, no label.
        d.fact_key(key, 0, name);
        d.metric(key, MX_COUNTER, counter, help, &[]);
    }
    // Text fact, no label.
    d.fact_key(TASK_ID, plane::FK_TEXT, "task_id");
}

impl ContentFacts {
    pub(crate) fn project(self, out: &mut dyn OutSink) -> Result<(), Fail> {
        out.fact(MESSAGES, self.messages)?;
        out.fact(PARTS, self.parts)?;
        Ok(())
    }

    pub(crate) fn observe(self, out: &mut dyn OutSink) -> Result<(), Fail> {
        if self.messages != 0 {
            out.metric(MESSAGES, MX_ADD, self.messages as f64, &[])?;
            out.metric(PARTS, MX_ADD, self.parts as f64, &[])?;
        }
        Ok(())
    }
}
