//! Génère l'icône .ico à partir de src/icon.rs et l'intègre dans l'exécutable Windows.

#[path = "src/icon.rs"]
#[allow(dead_code)]
mod icon;

use std::path::PathBuf;

fn main() {
    println!("cargo:rerun-if-changed=src/icon.rs");
    println!("cargo:rerun-if-changed=build.rs");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    let out = PathBuf::from(std::env::var("OUT_DIR").unwrap());

    let mut dir = ico::IconDir::new(ico::ResourceType::Icon);
    for size in [16, 20, 24, 32, 40, 48, 64, 128, 256] {
        let img = ico::IconImage::from_rgba_data(size, size, icon::render(size));
        dir.add_entry(ico::IconDirEntry::encode(&img).unwrap());
    }
    let ico_path = out.join("app.ico");
    dir.write(std::fs::File::create(&ico_path).unwrap()).unwrap();

    let rc_path = out.join("app.rc");
    let ico_str = ico_path.display().to_string().replace('\\', "/");
    std::fs::write(&rc_path, format!("1 ICON \"{ico_str}\"\n")).unwrap();
    embed_resource::compile(&rc_path, embed_resource::NONE)
        .manifest_optional()
        .unwrap();
}
