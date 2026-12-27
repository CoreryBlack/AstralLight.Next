/// memory—v1: The V6/V7 variants (durable SQL, DB-backed mirror, certified
/// memory) have been physically removed. The enum is uninhabited so that no
/// retired read surface can be constructed, not even behind a feature flag.
pub enum AuthorizationReadSurface {}

#[cfg(test)]
mod tests {
    use super::AuthorizationReadSurface;

    #[test]
    fn retired_surface_has_no_constructor() {
        // Adding any variant makes the exhaustive match fail at compile time.
        let _: fn(AuthorizationReadSurface) -> ! = |surface| match surface {};
    }
}
