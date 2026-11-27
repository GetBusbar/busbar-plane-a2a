// SPDX-License-Identifier: Apache-2.0
//! Content facts for request hooks and counters for incoming submissions. Retries and hook rewrites
//! never increment the counters.
use crate::ir::ContentFacts;
use busbar_plugin_abi::fail::Fail;
use busbar_plugin_abi::plane;
use busbar_plugin_abi::plugin::Describe;
use busbar_plugin_abi::records::{metric, Writer};

const MESSAGES: u32 = plane::FACT_KEY_FIRST;
const PARTS: u32 = plane::FACT_KEY_FIRST + 1;
/// The task id a session states once the agent holds its task (FACT_TEXT, declared under `task_id`, no label):
/// the plane's own fact, which core copies nowhere.
pub(crate) const TASK_ID: u32 = plane::FACT_KEY_FIRST + 2;
/// The projection key under which this plane states how many tools a request names (`D_PROJECT_KEY`).
pub(crate) const TOOL_COUNT_KEY: &str = "tool_count";

pub(crate) fn describe(d: &mut Describe<'_>) {
    d.item_text(plane::tag::D_PROJECT_KEY, TOOL_COUNT_KEY);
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
        let mut declaration = key.to_le_bytes().to_vec();
        declaration.extend_from_slice(&0u32.to_le_bytes()); // Numeric fact, no label.
        declaration.extend_from_slice(name.as_bytes());
        d.item(plane::tag::D_FACT_KEY, &declaration);
        d.metric(key, metric::MX_COUNTER, counter, help, &[]);
    }
    let mut task_id = TASK_ID.to_le_bytes().to_vec();
    task_id.extend_from_slice(&plane::FK_TEXT.to_le_bytes()); // Text fact, no label.
    task_id.extend_from_slice(b"task_id");
    d.item(plane::tag::D_FACT_KEY, &task_id);
}

impl ContentFacts {
    pub(crate) fn project(self, out: &mut impl Writer) -> Result<(), Fail> {
        out.put_fact(MESSAGES, self.messages)?;
        out.put_fact(PARTS, self.parts)?;
        Ok(())
    }

    pub(crate) fn observe(self, out: &mut impl Writer) -> Result<(), Fail> {
        if self.messages != 0 {
            out.put_metric(MESSAGES, metric::MX_ADD, self.messages as f64, &[])?;
            out.put_metric(PARTS, metric::MX_ADD, self.parts as f64, &[])?;
        }
        Ok(())
    }
}
