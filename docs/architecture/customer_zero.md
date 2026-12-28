# Try customer zero

28 December 2026 · [Design and release gates](../../spec/plan/customer-zero.md) · [Dated investigation](portability_blueprint.md) · [Archived study sources](../../archive/prototypes/customer_zero/README.md)

Two small, independently usable examples from this checkout. **Neither is a released SDK or an install-capable setup application.** They exercise different edges of the architecture. No new production symbols, publisher behavior or installed-state formats. The [current roadmap](../roadmap.md) supersedes the earlier in-progress CI snapshot in the report.

## I want a builder without an installation

From the root of a trusted checkout, choose fresh sibling directories outside the inputs. Use the path of a compatible Python 3 interpreter. The bootstrap assembles the existing Python entry points and modules. It never emits the product package itself.

```sh
python3 -I -S -B tools/portable_author.py ../usk-portable
python3 -I -S -B ../usk-portable/author.pyz --help
mkdir ../usk-self
python3 -I -S -B ../usk-portable/author.pyz build --source ../usk-portable/author.json --target python3-host --output-dir ../usk-self
python3 -I -S -B ../usk-portable/author.pyz inspect --bundle ../usk-self/product.bundle.json
```

The first path must **not exist**; the second must be an **empty directory**. The new study includes only the portable scope; the archived experiment used a different wrapper, filenames and scopes. Do not expect its published hash for these new bytes. `author.pyz` needs the host interpreter and standard library. `author.json` and the license are inputs for self-distribution. An unrelated product uses its own recipe. Output: unsigned local ZIP + JSON. No installer, self-update, signing, trust assertion, registry or service. Removing this builder cannot change the bundled payload.

Run `python3 -B -m unittest discover -s tests -p test_portable_author.py -v`. This checks the self inventory, selection receipt and reinspection, discards the seed, reconstructs the expected files at a different path, compares both output pairs, packages an independent fixture, and checks damaged bytes are refused. The original [author](../../tools/usk_bundle_author.py) and [selection](../../tools/usk_bundle_selection.py) own those semantics. Use `author.pyz selection --help` for the latter.

**Host floor evidence.** This test passed on Linux x86-64 with CPython 3.9.25, 3.11.18, 3.12.16 and 3.13.5. The [path API](https://docs.python.org/3/library/pathlib.html#pathlib.PurePath.is_relative_to) used by the existing author and selection modules was added in 3.9. Do not infer 3.7 compatibility from a grammar check, certify untested combinations, or bundle an old interpreter just because an old one passed. These tests use local trusted inputs, not hostile source directories. Repository maintenance and CI have their own dependencies.

## I want just one small native function

The existing presentation selector chooses a compatible offer with all required disclosure IDs. It never interprets an installer, authorizes an operation or grants platform support. A standalone C build requires only the source, its [namespaced study header](../../runtime/setup/presentation/include/usk_study/select.h), a C implementation with stddef.h and the license for redistribution. It uses the same code as the ordinary repository test.

```sh
cc -std=c90 -pedantic-errors -Wall -Wextra -Werror -Iruntime/setup/presentation/include runtime/setup/presentation/select.c tests/native/usk_presentation_select.c -o ../selector
../selector
```

The flags shown are for GCC-like compilers. [GCC documents](https://gcc.gnu.org/onlinedocs/gcc/Standards.html) why an explicit dialect and pedantic diagnostics matter. Test each supported compiler separately. An accepted CMake property is not proof of a strictly conforming compiler. A dialect does not select an ABI.

## I want to link it from a different project

Use the component as the top-level build. The existing full build at the repository root is still a hosted C/C++17 project with Python and CMake 3.21 or newer. It does not install the study. The small standalone build below enables C only and installs into a separate prefix.

```sh
cmake -S runtime/setup/presentation -B ../select-build -DCMAKE_BUILD_TYPE=Release -DCMAKE_INSTALL_PREFIX:PATH="$PWD/../select-kit"
cmake --build ../select-build --config Release --target install
```

From a different project, configure with an explicit prefix or set USKStudy_DIR to its lib/cmake/USKStudy directory. The target carries the include path. No C++ runtime is required by the C producer.

```cmake
find_package(USKStudy CONFIG REQUIRED)
target_link_libraries(my_client PRIVATE USKStudy::Select)
```

Run `python3 -B tests/sdk/study/check.py` with CMake and CTest on PATH. It copies only declared producer inputs, builds the standalone archive, moves the prefix, removes staged source and build tree, then compiles the existing stock C test and an independent C++98 source client in a fresh project against that prefix. It runs both clients. The full repository registers this test on native builds only. The staged test does not claim OS-level isolation.

**Observed here:** GCC/G++ 14.2.0 on Linux x86-64; direct C90 and the two relocated consumers succeeded. Tested CMake 3.14.4, 3.21.4 and 3.31.6. The small project's 3.10 policy minimum has not been exercised here. Older generators may need a different invocation. No implied Win32, vintage or non-x86 execution. The versions of CMake used to produce a package, consume it, or run repository tests need not be identical.

See [CMake dialect selection](https://cmake.org/cmake/help/latest/prop_tgt/C_STANDARD.html), [required levels](https://cmake.org/cmake/help/latest/prop_tgt/C_STANDARD_REQUIRED.html), [toolchains](https://cmake.org/cmake/help/latest/manual/cmake-toolchains.7.html) and [relocatable exports](https://cmake.org/cmake/help/latest/guide/importing-exporting/index.html). This is a test of the proposed public boundary; the names, struct layout and host-local IDs do not constitute an adopted SPI.

## What to do next

Apply the same test to read-only ownership observations before moving a writer. Exercise a stock client and a separate adapter with partial, unknown, conflicting and changing native facts. Derive a minimal source list plus target closure, measure actual loader imports, and fail on private fallbacks. Close both delegated and USK-owned self-maintenance separately. Earlier successful dpkg observations were confined to a disposable alternate root. The new routine tests never run that installation exercise.
