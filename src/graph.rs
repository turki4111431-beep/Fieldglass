use crate::{
    desktop::{Action, Desktop, Page},
    model::Edge,
    ui::*,
};
use gpui::*;
use std::collections::{BTreeMap, BTreeSet};
pub type RouteMap<'a> = BTreeMap<(String, String), Vec<(usize, &'a Edge)>>;
pub fn diagram(d: &Desktop, groups: &RouteMap, cx: &Context<Desktop>) -> Div {
    let routes = groups.iter().skip(d.offset).take(6).collect::<Vec<_>>();
    let assets = routes
        .iter()
        .flat_map(|(_, e)| e.iter().map(|(i, _)| *i))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .take(6)
        .collect::<Vec<_>>();
    let h = 40. * (routes.len().max(assets.len()).max(1) as f32) + 20.;
    let mut pairs = BTreeSet::new();
    for (j, (_, edges)) in routes.iter().enumerate() {
        for (id, _) in *edges {
            if let Ok(i) = assets.binary_search(id) {
                pairs.insert((i, j));
            }
        }
    }
    let links = canvas(
        |_, _, _| (),
        move |b, _, w, _| {
            let x = b.origin.x + b.size.width * 0.34;
            let end = b.origin.x + b.size.width * 0.66;
            let mid = (x + end) * 0.5;
            for &(i, j) in &pairs {
                let y = b.origin.y + px(26. + 40. * i as f32);
                let y2 = b.origin.y + px(26. + 40. * j as f32);
                let mut pen = PathBuilder::stroke(px(1.8));
                pen.move_to(point(x, y));
                pen.cubic_bezier_to(point(end, y2), point(mid, y), point(mid, y2));
                if let Ok(path) = pen.build() {
                    w.paint_path(path, rgb(0x69bca6));
                }
            }
        },
    )
    .absolute()
    .size_full();
    let mut body = div()
        .relative()
        .w_full()
        .h(px(h))
        .rounded_md()
        .bg(rgb(BASE))
        .child(links);
    for (i, id) in assets.iter().enumerate() {
        let id = *id;
        body = body.child(
            row()
                .id(("graph-asset", i))
                .absolute()
                .left_0()
                .top(px(10. + i as f32 * 40.))
                .w(relative(0.34))
                .h(px(32.))
                .px_2()
                .rounded_md()
                .border_1()
                .border_color(rgb(0x41596c))
                .bg(rgb(0x20303d))
                .cursor_pointer()
                .hover(|s| s.bg(rgb(0x2c4655)))
                .on_click(cx.listener(move |v, _, w, cx| {
                    v.act(Action::Nav(Page::Assets), w, cx);
                    v.act(Action::Asset(id), w, cx);
                }))
                .child(mono(d.snap.assets[id].path.clone(), 0xc3daf1).truncate()),
        );
    }
    for (i, ((method, path), _)) in routes.iter().enumerate() {
        body = body.child(
            row()
                .absolute()
                .right_0()
                .top(px(10. + i as f32 * 40.))
                .w(relative(0.34))
                .h(px(32.))
                .px_2()
                .rounded_md()
                .border_1()
                .border_color(rgb(0x37594f))
                .bg(rgb(0x193329))
                .child(mono(format!("{method} {path}"), MINT).truncate()),
        );
    }
    col().gap_2().child(row().justify_between().child(mono("ARTIFACTS",MUTED)).child(mono("ROUTES",MUTED))).child(body)
        .child(txt("Graph preview shows up to six artifacts and routes on this page. Select an artifact to inspect its evidence.",12.,MUTED))
}
