//! Right-click menu registration.
//!
//! Everything is **per user**: the program is copied to `%LOCALAPPDATA%\Programs\Rusterfold`
//! and the menu entries are written under `HKEY_CURRENT_USER\Software\Classes`. No
//! administrator rights are needed, and none are requested - so a bug in Rusterfold can never
//! do more than the signed-in person could do anyway.

#[cfg(not(windows))]
use anyhow::{bail, Result};

#[cfg(windows)]
mod imp {
    use anyhow::{anyhow, bail, Context, Result};
    use std::{fs, io, os::windows::process::CommandExt, path::PathBuf, process::Command};
    use winreg::{enums::HKEY_CURRENT_USER, RegKey};

    /// (registry key name, text in the menu, program argument)
    const VERBS: [(&str, &str, &str); 2] = [
        ("Rusterfold.Lock", "Set Folder Password", "--lock"),
        ("Rusterfold.Unlock", "Unlock Folder", "--unlock"),
    ];
    /// (where the menu lives, placeholder Explorer fills in with the folder)
    const SCOPES: [(&str, &str); 2] = [
        (r"Directory\shell", "%1"),            // right-click on a folder
        (r"Directory\Background\shell", "%V"), // right-click on empty space inside a folder
    ];
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    fn install_dir() -> Result<PathBuf> {
        let base = std::env::var_os("LOCALAPPDATA")
            .ok_or_else(|| anyhow!("the LOCALAPPDATA variable is not set"))?;
        Ok(PathBuf::from(base).join("Programs").join("Rusterfold"))
    }

    pub fn install() -> Result<()> {
        let src = std::env::current_exe()?.canonicalize()?;
        let dir = install_dir()?;
        fs::create_dir_all(&dir).with_context(|| format!("cannot create {}", dir.display()))?;
        let dst = dir.join("rusterfold.exe");
        let same = dst.canonicalize().map(|d| d == src).unwrap_or(false);
        if !same {
            fs::copy(&src, &dst).with_context(|| {
                format!(
                    "cannot copy the program to {} (is an old copy still open?)",
                    dst.display()
                )
            })?;
        }
        let exe = dst
            .to_str()
            .ok_or_else(|| anyhow!("the install path is not valid Unicode"))?;
        if exe.contains('"') {
            bail!("the install path contains a quote character");
        }

        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        for (scope, placeholder) in SCOPES {
            for (id, label, flag) in VERBS {
                let path = format!(r"Software\Classes\{scope}\{id}");
                let (key, _) = hkcu
                    .create_subkey(&path)
                    .with_context(|| format!("cannot write HKCU\\{path}"))?;
                key.set_value("", &label.to_string())?;
                let (cmd, _) = key.create_subkey("command")?;
                cmd.set_value("", &format!("\"{exe}\" {flag} \"{placeholder}\""))?;
            }
        }
        println!("Installed to {}", dst.display());
        println!("Menu entries added for the current user (no administrator rights needed).");
        Ok(())
    }

    pub fn uninstall() -> Result<()> {
        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        for (scope, _) in SCOPES {
            for (id, _, _) in VERBS {
                let path = format!(r"Software\Classes\{scope}\{id}");
                match hkcu.delete_subkey_all(&path) {
                    Ok(()) => {}
                    Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                    Err(e) => return Err(anyhow::Error::new(e).context(format!("cannot remove HKCU\\{path}"))),
                }
            }
        }
        println!("Menu entries removed.");

        // The running program cannot delete itself, so a helper deletes the folder a moment
        // after this process has exited.
        let dir = install_dir()?;
        if dir.exists() {
            let script = format!(
                "/C ping -n 3 127.0.0.1 >nul & rmdir /s /q \"{}\"",
                dir.display()
            );
            let spawned = Command::new("cmd")
                .raw_arg(script)
                .creation_flags(CREATE_NO_WINDOW)
                .spawn();
            match spawned {
                Ok(_) => println!("The program folder {} will be deleted in a moment.", dir.display()),
                Err(_) => println!("You can now delete {} yourself.", dir.display()),
            }
        }
        println!("Folders that are still locked stay locked. Unlock them first if you want them open.");
        Ok(())
    }
}

#[cfg(windows)]
pub use imp::{install, uninstall};

#[cfg(not(windows))]
pub fn install() -> Result<()> {
    bail!(
        "The right-click menu only exists on Windows. \
         Elsewhere, use:  rusterfold --lock <folder>  /  rusterfold --unlock <folder>"
    )
}

#[cfg(not(windows))]
pub fn uninstall() -> Result<()> {
    bail!("There is no right-click menu to remove on this system.")
}
