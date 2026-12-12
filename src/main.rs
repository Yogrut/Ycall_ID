use anyhow::{Context, Result};
use std::{future::IntoFuture, time::Duration};
use ycall_web::{app, config::Config, id_admin};
#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "ycall_web=info".into()),
        )
        .init();
    let config = Config::load()?;
    let args: Vec<String> = std::env::args().skip(1).collect();
    let bind = config.bind;
    let admin_bind = config.admin.as_ref().map(|admin| admin.bind);
    let Some(app) = ycall_web::cli::command(config, &args).await? else {
        return Ok(());
    };
    let federation = match ycall_web::federation::Settings::load()? {
        Some(settings) => Some(ycall_web::federation::Service::initialize(&app, settings).await?),
        None => None,
    };
    let public = tokio::net::TcpListener::bind(bind)
        .await
        .context("ID 公共 API 监听失败")?;
    let admin = match admin_bind {
        Some(bind) => Some(
            tokio::net::TcpListener::bind(bind)
                .await
                .context("ID 管理监听失败")?,
        ),
        None => None,
    };
    let (stop, receiver) = tokio::sync::watch::channel(false);
    let mut services = tokio::task::JoinSet::new();
    if let Some(federation) = federation {
        services.spawn(federation.run(app.clone(), receiver.clone()));
    }
    if let Some(listener) = admin {
        tracing::info!(address=%listener.local_addr()?,"Ycall ID administration listener ready");
        let mut cancel = receiver.clone();
        services.spawn(
            axum::serve(
                listener,
                id_admin::router(app.clone())
                    .into_make_service_with_connect_info::<std::net::SocketAddr>(),
            )
            .with_graceful_shutdown(async move {
                let _ = cancel.changed().await;
            })
            .into_future(),
        );
    }
    tracing::info!(address=%public.local_addr()?,"Ycall website account service ready");
    let mut cancel = receiver;
    services.spawn(
        axum::serve(
            public,
            app::router(app.clone()).into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .with_graceful_shutdown(async move {
            let _ = cancel.changed().await;
        })
        .into_future(),
    );
    let first = tokio::select! {result=services.join_next()=>result,_=shutdown()=>None};
    let _ = stop.send(true);
    tokio::time::timeout(Duration::from_secs(15), async {
        while let Some(result) = services.join_next().await {
            result??;
        }
        while !app.idle() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        Ok::<_, anyhow::Error>(())
    })
    .await
    .context("ID 停服等待超时")??;
    if let Some(result) = first {
        result??;
    }
    Ok(())
}
async fn shutdown() {
    #[cfg(unix)]
    {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut term) => {
                tokio::select! {_=term.recv()=>{},_=tokio::signal::ctrl_c()=>{}}
            }
            Err(error) => {
                tracing::error!(%error,"signal listener failed");
            }
        }
    }
    #[cfg(not(unix))]
    if let Err(error) = tokio::signal::ctrl_c().await {
        tracing::error!(%error,"signal listener failed");
    }
}
