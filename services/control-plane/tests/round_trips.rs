//! How many times a request goes to Postgres and back. Each trip is network latency the user waits for, while the
//! request holds one of the pool's few connections, so the numbers here are budgets: a change that needs more trips
//! raises them on purpose.

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use axum::http::StatusCode;
use common::people::World;
use ls_control_plane::db::{Database, PoolSettings, sql};
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// Forwards connections to Postgres and counts the trips: an answer that follows a question.
#[derive(Clone, Default)]
struct Wire(Arc<AtomicUsize>);

impl Wire {
    fn open(&self, port: u16) -> u16 {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let listener = TcpListener::from_std(listener).unwrap();
        let here = listener.local_addr().unwrap().port();
        let trips = self.0.clone();
        tokio::spawn(async move {
            while let Ok((client, _)) = listener.accept().await {
                let trips = trips.clone();
                tokio::spawn(async move {
                    let server = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
                    let (mut from_client, mut to_client) = client.into_split();
                    let (mut from_server, mut to_server) = server.into_split();
                    let asked = Arc::new(AtomicBool::new(false));
                    let waiting = asked.clone();
                    tokio::spawn(async move {
                        let mut buf = vec![0; 65536];
                        while let Ok(n @ 1..) = from_client.read(&mut buf).await {
                            asked.store(true, Ordering::SeqCst);
                            if to_server.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    });
                    let mut buf = vec![0; 65536];
                    while let Ok(n @ 1..) = from_server.read(&mut buf).await {
                        if waiting.swap(false, Ordering::SeqCst) {
                            trips.fetch_add(1, Ordering::SeqCst);
                        }
                        if to_client.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });
        here
    }

    /// The trips since the last call, once the connections are back in the pool.
    async fn take(&self) -> usize {
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        self.0.swap(0, Ordering::SeqCst)
    }
}

#[tokio::test]
async fn a_signed_in_request_stays_within_its_round_trips() {
    let wire = Wire::default();
    let w = World::start_on(
        |state| state,
        |pg| {
            // One connection, so its prepared statements are warm after the first call.
            let settings = PoolSettings {
                max_connections: 1,
                ..PoolSettings::default()
            };
            let app = pg.app();
            let port = wire.open(app.get_port());
            Database::connect_lazy(app.host("127.0.0.1").port(port), settings)
        },
    )
    .await;
    let alice = w.person("alice").await;
    let create = |name: &'static str| {
        w.as_("alice")
            .org(alice.org)
            .post("/v1/projects", json!({ "name": name }))
    };
    let list = || w.as_("alice").org(alice.org).get("/v1/projects");
    // Warm up: statements prepared, ids known.
    create("one").await.expect(StatusCode::CREATED);
    create("two").await.expect(StatusCode::CREATED);
    for _ in 0..2 {
        list().await.expect(StatusCode::OK);
    }
    wire.take().await;

    list().await.expect(StatusCode::OK);
    let read = wire.take().await;
    create("three").await.expect(StatusCode::CREATED);
    let write = wire.take().await;
    println!("round trips: read {read}, write {write}");
    // The count ends with the pool's own check of a returned connection, once per transaction.
    assert!(read <= 17, "listing projects took {read} round trips");
    assert!(write <= 35, "creating a project took {write} round trips");
}

/// Background jobs share a few of the pool's connections, so the request that wakes a paused process does not wait
/// behind them; a transaction one opens inside its own does not wait for a slot of its own.
#[tokio::test]
async fn background_jobs_never_hold_the_whole_pool() {
    let pg = common::Pg::migrated().await;
    let db = pg.app_db(PoolSettings::default());
    let running = Arc::new(AtomicUsize::new(0));
    let most = Arc::new(AtomicUsize::new(0));
    let jobs = (0..8).map(|_| {
        let (db, running, most) = (db.for_background(), running.clone(), most.clone());
        tokio::spawn(async move {
            let inner = db.clone();
            db.without_org(move |_| {
                Box::pin(async move {
                    most.fetch_max(running.fetch_add(1, Ordering::SeqCst) + 1, Ordering::SeqCst);
                    let one: i32 = inner
                        .without_org(|c| {
                            Box::pin(
                                async move { sql::query_scalar("SELECT 1").fetch_one(c).await },
                            )
                        })
                        .await?;
                    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                    running.fetch_sub(1, Ordering::SeqCst);
                    Ok::<_, sql::Error>(one)
                })
            })
            .await
        })
    });
    for job in jobs.collect::<Vec<_>>() {
        assert_eq!(job.await.unwrap().unwrap(), 1);
    }
    assert!((1..=3).contains(&most.load(Ordering::SeqCst)));
}
