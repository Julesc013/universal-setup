# Universal Setup C SDK

Universal Setup 1.0.0 installs the implemented USK C ABI 1.0, static and shared
libraries, public USK headers, public schemas, the reviewed ABI manifest, and
relocatable CMake package metadata.

```cmake
find_package(UniversalSetup 1.0.0 EXACT CONFIG REQUIRED)
target_link_libraries(my_consumer PRIVATE UniversalSetup::CoreStatic)
```

Use `UniversalSetup::CoreShared` for the shared library. Its imported target
propagates the Windows `USK_USE_SHARED` declaration automatically. Consumers
that only inspect declarations can use `UniversalSetup::Headers`.

The source repository's `usu` declarations are deliberately not installed:
their callable runtime is not implemented or exported. The experimental SDK
exports the five functions in the [ABI manifest](../contracts/abi/usk_c_abi.v1.toml),
including the opt-in `usk_context_create_publisher_v1`. Presence of the
symbol does not establish that a publisher exists, or that it is qualified.
The standalone presentation study is not part of this package.
Private C++ lifecycle, archive, transaction, state, and policy types are not
installed or exported as SDK targets.

The CMake package version, C ABI version, and contract maturity are separate:
the package is 1.0.0, the C ABI is 1.0, and the product-package and setup-recipe
contracts remain fixture-qualified. Installing this SDK grants no acquisition,
network, credential, live-mutation, consumer-adoption, signing, publication, or
product authority.

Every install generates
`share/universal-setup/provider-package-manifest.v1.json` after all package
files are present. It binds the exact source commit/tree/ref, package and C ABI
identity, v1 installed-state and transaction-journal formats, public headers,
contracts, CMake targets, toolchain/profile, licences, and SHA-256 for every
installed artifact. A source archive without Git metadata must supply the
exact source identity and explicitly opt into the archive-source path at
configure time.
