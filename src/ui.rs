use super::desktop::{Action, Desktop};
use gpui::*;
pub const BASE: u32 = 0x0e151b;
pub const NAV: u32 = 0x101b22;
pub const CARD: u32 = 0x152129;
pub const LINE: u32 = 0x2a3a43;
pub const INK: u32 = 0xe6efef;
pub const MUTED: u32 = 0x9bafb5;
pub const MINT: u32 = 0x76e4bb;
pub fn col() -> Div {
    div().flex().flex_col().min_w_0()
}
pub fn row() -> Div {
    div().flex().items_center().min_w_0()
}
pub fn txt(s: impl Into<SharedString>, sz: f32, color: u32) -> Div {
    div()
        .text_size(px(sz))
        .text_color(rgb(color))
        .child(s.into())
}
pub fn mono(s: impl Into<SharedString>, color: u32) -> Div {
    txt(s, 12., color).font_family("Consolas")
}
pub fn heading(s: impl Into<SharedString>) -> Div {
    txt(s, 18., INK).font_weight(FontWeight::SEMIBOLD)
}
pub fn panel() -> Div {
    col()
        .bg(rgb(CARD))
        .border_1()
        .border_color(rgb(LINE))
        .rounded_lg()
        .p_5()
        .gap_3()
}
pub fn assessment_color(class: Option<crate::assessment::Class>) -> u32 {
    use crate::assessment::Class;
    match class {
        Some(Class::Verified) => 0xffa29c,
        Some(Class::Strong) => 0xf3c887,
        Some(Class::Potential) => 0x90bffc,
        Some(Class::Configuration) => 0xbaa8ea,
        Some(Class::Information) => MINT,
        None => MUTED,
    }
}
pub fn assessment_badge(a: crate::assessment::Assessment) -> Div {
    pill(a.short(), assessment_color(a.class))
}
pub fn pill(s: &str, color: u32) -> Div {
    mono(s.to_owned(), color)
        .px_2()
        .py_0p5()
        .border_1()
        .border_color(rgb(LINE))
        .rounded_sm()
        .flex_none()
}
pub fn button(
    id: String,
    label: impl Into<SharedString>,
    act: Action,
    primary: bool,
    cx: &Context<Desktop>,
) -> Stateful<Div> {
    div()
        .id(SharedString::from(id))
        .flex_none()
        .cursor_pointer()
        .px_3()
        .py_2()
        .rounded_md()
        .border_1()
        .border_color(rgb(if primary { MINT } else { LINE }))
        .bg(rgb(if primary { MINT } else { CARD }))
        .text_color(rgb(if primary { 0x103227 } else { INK }))
        .text_size(px(13.))
        .font_weight(FontWeight::SEMIBOLD)
        .hover(move |s| s.bg(rgb(if primary { 0x98f3ce } else { 0x263940 })))
        .on_click(cx.listener(move |v, _, w, cx| v.act(act.clone(), w, cx)))
        .child(label.into())
}
pub fn item(
    id: String,
    title: String,
    meta: String,
    act: Action,
    cx: &Context<Desktop>,
) -> Stateful<Div> {
    row()
        .id(SharedString::from(id))
        .cursor_pointer()
        .justify_between()
        .gap_3()
        .px_3()
        .py_3()
        .rounded_md()
        .bg(rgb(CARD))
        .border_b_1()
        .border_color(rgb(LINE))
        .hover(|x| x.bg(rgb(0x20313a)))
        .on_click(cx.listener(move |v, _, w, cx| v.act(act.clone(), w, cx)))
        .child(txt(title, 14., INK).min_w_0().truncate())
        .child(mono(meta, MUTED).flex_none())
}
pub fn metric(name: &str, value: impl ToString, color: u32) -> Div {
    panel()
        .flex_1()
        .min_w(px(135.))
        .gap_2()
        .child(txt(name.to_owned(), 13., MUTED))
        .child(txt(value.to_string(), 32., color).font_weight(FontWeight::SEMIBOLD))
}
pub fn pair(k: &str, v: impl Into<String>) -> Div {
    row()
        .flex_wrap()
        .gap_2()
        .justify_between()
        .child(txt(k.to_owned(), 13., MUTED))
        .child(mono(v.into(), INK))
}
