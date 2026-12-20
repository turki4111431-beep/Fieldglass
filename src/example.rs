use anyhow::Result;
use std::{
    io::{Read, Write},
    path::{Path, PathBuf},
};
pub fn create(parent: &Path) -> Result<PathBuf> {
    let files = [
        ("client.ts", include_str!("../sample/client.ts")),
        ("session.js", include_str!("../sample/session.js")),
        ("api.json", include_str!("../sample/api.json")),
        ("checkout.har", include_str!("../sample/checkout.har")),
        ("session.har", include_str!("../sample/session.har")),
        ("database.json", include_str!("../sample/database.json")),
        (
            "package-lock.json",
            include_str!("../sample/package-lock.json"),
        ),
    ];
    // Leave edited copies intact. The sample opens a directory containing only bundled files.
    let mut index = 1usize;
    let root = loop {
        let dest = parent.join(if index == 1 {
            "Atlas sample".into()
        } else {
            format!("Atlas sample {index}")
        });
        std::fs::create_dir_all(&dest)?;
        let root = crate::scope::authorize(&dest)?;
        let mut matches = true;
        for entry in root.read_dir()? {
            let path = entry?.path();
            let known = files
                .iter()
                .find(|(name, _)| path.file_name().is_some_and(|p| p == *name));
            let Some((_, expected)) = known else {
                matches = false;
                break;
            };
            let Ok(mut f) = crate::scope::open_file(&root, &path) else {
                matches = false;
                break;
            };
            if f.metadata()?.len() != expected.len() as u64 {
                matches = false;
                break;
            }
            let mut bytes = Vec::new();
            f.read_to_end(&mut bytes)?;
            if bytes != expected.as_bytes() {
                matches = false;
                break;
            }
        }
        if matches {
            break root;
        }
        index += 1;
    };
    for (name, body) in files {
        match std::fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(root.join(name))
        {
            Ok(mut f) => f.write_all(body.as_bytes())?,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => (),
            Err(e) => return Err(e.into()),
        }
    }
    Ok(root)
}
