use std::cell::RefCell;

use serde_json::{Value, json};

use crate::B128;

thread_local! {
    static EVENTS: RefCell<Option<Vec<Value>>> = const { RefCell::new(None) };
}

pub fn start() {
    EVENTS.with(|events| *events.borrow_mut() = Some(Vec::new()));
}

pub fn event(kind: &str, value: Value) {
    EVENTS.with(|events| {
        if let Some(events) = events.borrow_mut().as_mut() {
            events.push(json!({"event": kind, "data": value}));
        }
    });
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|x| format!("{x:02x}")).collect()
}

pub fn fields(values: &[B128]) -> Vec<String> {
    values
        .iter()
        .map(|v| hex(&u128::from(v.val()).to_le_bytes()))
        .collect()
}

pub fn finish() -> Vec<Value> {
    EVENTS.with(|events| events.borrow_mut().take().expect("trace was started"))
}
