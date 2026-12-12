use crate::{
    app,
    config::Config,
    crypto::Secrets,
    store::{username, Store},
};
use anyhow::{bail, Context, Result};

/// Standalone Ycall ID account store and CLI.
/// A pre-existing database must always be opened with its original master key.
pub async fn command(config: Config, args: &[String]) -> Result<Option<app::Shared>> {
    // Invalid invocations must not create a master key or open/migrate account data.
    match args.first().map(String::as_str) {
        Some("federation-key") if args.len()==1 => {},
        Some("federation-trust") if args.len()==3 => {
            crate::config::origin(&args[1])?;
            crate::federation::public_key(&args[2])?;
        },
        None => {},
        Some("serve") if args.len() == 1 => {},
        Some("create-user" | "create-admin" | "unlock" | "reset-password" | "reset-totp" | "backup") if args.len() == 2 => {},
        _ => bail!("Commands: serve / create-admin <name> / create-user <name> / unlock <name> / reset-password <name> / reset-totp <name> / backup <new-file> / federation-key / federation-trust <origin> <public-key>"),
    }
    if args.first().map(String::as_str) == Some("backup") {
        Store::backup_existing(
            &config.database,
            std::path::Path::new(args.get(1).context("backup <new-file>")?),
        )?;
        println!("Account database backed up. Keep the original master key with the backup.");
        return Ok(None);
    }
    if config.database.exists() && !config.master_key.exists() {
        bail!("Account database exists but its master key is missing. Restore the original key.");
    }
    let store = Store::open(
        &config.database,
        Secrets::load(&config.master_key)?,
        config.lock_threshold,
    )?;
    store.init_web().await?;
    match args.first().map(String::as_str) {
        Some("federation-trust") => {
            store.trust_federation_root(args[1].clone(),args[2].clone()).await?;
            println!("ID root pin updated. Verify the peer key out of band and restart ID to reload trust. Manual peer configuration must use the same key.");
            return Ok(None);
        }
        Some("federation-key") => {
            println!("{}", store.federation_public_key().await?);
            return Ok(None);
        }
        Some("create-user" | "create-admin") => {
            let name = args.get(1).context("create-user <name>")?.clone();
            let password = rpassword::prompt_password("Password (8-20 characters, any combination): ")?;
            crate::crypto::validate_new_password(&password)?;
            println!("Tip: use a longer, unique password. Short or simple passwords are easier to guess.");
            if password != rpassword::prompt_password("Confirm password: ")? {
                bail!("Passwords do not match");
            }
            store
                .create_user(name.clone(), password, if args[0]=="create-admin" {tsw_protocol::Role::Admin} else {tsw_protocol::Role::User}, "cli".into())
                .await?;
            println!("Account created: {name}");
            return Ok(None);
        }
        Some("unlock" | "reset-password" | "reset-totp") => {
            let name = username(args.get(1).context("Account name required")?)?;
            let user = store
                .users()
                .await?
                .into_iter()
                .find(|u| username(&u.username).ok().as_deref() == Some(name.as_str()))
                .context("Account not found")?;
            match args[0].as_str() {
                "unlock" => store.unlock("cli".into(), user.id).await?,
                "reset-totp" => store.reset_totp(user.id).await?,
                _ => {
                    let password = rpassword::prompt_password("New password (8-20 characters, any combination): ")?;
                    crate::crypto::validate_new_password(&password)?;
                    println!("Tip: use a longer, unique password. Short or simple passwords are easier to guess.");
                    if password != rpassword::prompt_password("Confirm new password: ")? {
                        bail!("Passwords do not match");
                    }
                    store.reset_password("cli".into(), user.id, password).await?;
                }
            }
            println!("Account updated; previous sessions invalidated. Password/TOTP resets do not unlock the account.");
            return Ok(None);
        }
        Some("serve") | None => {},
        _ => bail!("Commands: serve / create-admin <name> / create-user <name> / unlock <name> / reset-password <name> / reset-totp <name> / backup <new-file>"),
    }
    Ok(Some(app::App::new(config, store)))
}
