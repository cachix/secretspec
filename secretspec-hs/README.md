# secretspec (Haskell SDK)

Haskell bindings for [SecretSpec](https://secretspec.dev/), a declarative secrets
manager. A thin client over the `libsecretspec` C ABI, linked at build time via
the Haskell FFI. Resolution happens in the Rust core, so the SDK inherits every
provider with no Haskell-side logic.

> The embedded ABI and its pkg-config file are named `libsecretspec` in
> SecretSpec 0.20+. Through 0.19 they were named `secretspec-ffi` and
> `secretspec_ffi.pc`.

```haskell
import qualified SecretSpec as S
import qualified Data.Map.Strict as Map
import Data.Function ((&))

main :: IO ()
main = do
  resolved <-
    S.load
      ( S.builder
          & S.withProvider "keyring://"
          & S.withProfile "production"
          & S.withReason "boot web app"
      )

  print (S.resolvedProvider resolved, S.resolvedProfile resolved)
  case Map.lookup "DATABASE_URL" (S.resolvedSecrets resolved) of
    Just db -> print (S.get db) -- the value, or the file path for as_path secrets
    Nothing -> pure ()
  S.setAsEnv resolved           -- export everything into the process environment
```

A missing required secret throws `MissingRequiredError`; any other failure
throws `SecretSpecError` (with a stable `errorKind`).

## Scopes (0.17+)

Use `withScope "api"` to resolve only a named `[scopes.api]` subset. Both
`resolvedScope` and `reportScope` return the selected scope:

```haskell
resolved <- S.load (S.builder & S.withScope "api")
```

## Cleanup

`as_path` uses private temporary files. SDK cleanup releases visible files and
hidden composition dependencies (0.22+). Files must be explicitly cleaned up;
they are not removed automatically on process exit. See
[file delivery and lifetimes](https://secretspec.dev/reference/configuration/#as_path-option).


`as_path` paths remain valid after resolution until explicit cleanup. Call
`SecretSpec.close resolved` when done so the secret files do not accumulate in
the temp dir.

## Value-free report

`SecretSpec.report` returns the inventory/preflight view: per-secret status and
provenance, never a value. Unlike `load`, it does not throw when a required
secret is missing — it appears as a `SecretReport` with `srStatus`
`"missing_required"`.

```haskell
rep <- S.report (S.builder & S.withProfile "production")
mapM_ (\s -> print (S.srName s, S.srStatus s, S.srRequired s)) (S.reportSecrets rep)
```

## Typed access (codegen)

Generate a typed record with `secretspec schema` plus
[quicktype](https://quicktype.io), then decode `SecretSpec.fieldsJson resolved`:

```bash
secretspec schema | quicktype -s schema --top-level SecretSpec --lang haskell -o Secrets.hs
```

## Building

For a manual static build, disable `pkg-config`, stage `libsecretspec.a` in
its own directory, and pass its native dependencies to the linker.

```bash
cargo build -p libsecretspec
TARGET="$(cargo metadata --no-deps --format-version 1 \
  | grep -o '"target_directory":"[^"]*"' | head -1 | sed 's/.*:"\(.*\)"/\1/')"

LIBDIR="$(mktemp -d)"
cp "$TARGET/debug/libsecretspec.a" "$LIBDIR/"
NATIVE_LIBS="$(cargo rustc -q -p libsecretspec --crate-type staticlib -- \
  --print native-static-libs 2>&1 | sed -n 's/^note: native-static-libs: //p' | tail -1)"

cabal build -f-use-pkg-config --extra-lib-dirs="$LIBDIR" --ghc-options="-optl${NATIVE_LIBS// / -optl}"
cabal test -f-use-pkg-config --extra-lib-dirs="$LIBDIR" --ghc-options="-optl${NATIVE_LIBS// / -optl}"
```

### Linking with pkg-config (0.19+)

Install one library type with [cargo-c](https://github.com/lu-zero/cargo-c):

```bash
# Use "static" (the default) or "shared"; use separate prefixes for both.
bash libsecretspec/scripts/cinstall.sh "$PREFIX" static
```

SDK releases after 0.22.0 enable `pkg-config` by default. The explicit flag
works with older releases too.

```bash
cd secretspec-hs
PKG_CONFIG_PATH="$PREFIX/lib/pkgconfig" cabal build -f use-pkg-config
PKG_CONFIG_PATH="$PREFIX/lib/pkgconfig" cabal test  -f use-pkg-config
```

A shared install in a non-system prefix also requires `PREFIX/lib` in the
platform's runtime library search path.

From the repository root, create a source tarball with
`bash scripts/haskell-sdist.sh secretspec-hs/dist-newstyle/sdist`. The script
copies the shared conformance fixtures into the package so `cabal test` works
from the unpacked tarball.
