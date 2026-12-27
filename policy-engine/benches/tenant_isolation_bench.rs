use criterion::{black_box, criterion_group, criterion_main, Criterion};
use policy_engine::DataScopeFilterResolver;

fn bench_data_scope_resolve(c: &mut Criterion) {
    let resolver = DataScopeFilterResolver::new();
    let rt = tokio::runtime::Runtime::new().unwrap();
    let ctx = astral_types::PolicyContext::builder()
        .action("read".into())
        .tenant_id(Some(42))
        .domain_id(Some(10))
        .user_id(Some(100))
        .build();

    c.bench_function("tenant_isolation/data_scope_resolve", |b| {
        b.iter(|| {
            rt.block_on(async {
                black_box(resolver.resolve(&ctx).await);
            });
        });
    });

    let ctx_personal = astral_types::PolicyContext::builder()
        .action("personal:read".into())
        .tenant_id(Some(42))
        .user_id(Some(100))
        .build();
    c.bench_function("tenant_isolation/data_scope_resolve_personal", |b| {
        b.iter(|| {
            rt.block_on(async {
                black_box(resolver.resolve(&ctx_personal).await);
            });
        });
    });
}

criterion_group!(tenant_isolation_benches, bench_data_scope_resolve);
criterion_main!(tenant_isolation_benches);
