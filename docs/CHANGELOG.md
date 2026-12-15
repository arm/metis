# Changelog

## Unreleased


### Bug Fixes

* **review:** Reject token-limited structured, text, and tool-loop responses before parsing or executing tools, retaining completed tool evidence across retries. Exhausted retries and missing or invalid review output no longer become successful empty reviews. Invalidate earlier simple-review checkpoints; completed empty reviews remain valid.
* **config:** Stop automatically loading working-directory or repository `metis.yaml` / `metis.yml`, preventing untrusted repository configuration from redirecting authenticated model requests. Custom configuration now requires `--config PATH`; otherwise Metis uses packaged defaults.
* **source:** Avoid repeated source-prefix scans and line hashing when resolving chunk anchors in minified or repetitive files, preserving source locations and anchor identities.
* **providers:** Omit `temperature` from OpenAI Responses requests for every `gpt-6*` model, not only `gpt-6-astra`.
* **providers:** Preserve `llm_provider.access_programs` for OpenAI and vLLM chat providers, validate category/program strings, and send the mapping as a top-level Responses API body field instead of silently dropping it.
* **providers:** Forward configured reasoning effort to the native Bedrock, Bedrock Mantle, and Anthropic SDKs, preserving query overrides and SDK validation. Correct the Bedrock Claude Opus 4.8 example model ID.
* **review:** Treat tokenizer special-token strings in source code as ordinary text during token counting.
* **reachability:** Reuse a graph-wide reverse-call index during finding annotation and bound backward source-path searches by visited functions.


## [2.2.0](https://github.com/arm/metis/compare/metis-v2.1.0...metis-v2.2.0) (2026-12-15)


### Features

* **providers:** add query and document embedding templates ([#413](https://github.com/arm/metis/issues/413)) ([6500866](https://github.com/arm/metis/commit/650086673ed0f996a6e5bcc9a467d910890f718f))
* **triage:** support loading sarif from file path ([#416](https://github.com/arm/metis/issues/416)) ([e2ceadc](https://github.com/arm/metis/commit/e2ceadc3a8af6e43668ed81fff86ea1d6229e501))


### Bug Fixes

* **compilation-profile:** enforce build scope ([#419](https://github.com/arm/metis/issues/419)) ([e57f147](https://github.com/arm/metis/commit/e57f1474dab630ab7560f6aff4e0689164e014b4))
* **review:** enforce source visibility and keep generated reports in … ([#424](https://github.com/arm/metis/issues/424)) ([80b78c7](https://github.com/arm/metis/commit/80b78c785d3a199076b80d6f5fd1e2a6729e013b))


### Performance Improvements

* **review:** parallelize patch file reviews ([#422](https://github.com/arm/metis/issues/422)) ([d2fb440](https://github.com/arm/metis/commit/d2fb44032862691ea73e8804398e1d0c2e067994))
* **review:** parallelize searches and reuse navigation prompts ([#427](https://github.com/arm/metis/issues/427)) ([a3e3f97](https://github.com/arm/metis/commit/a3e3f97d9cf89e4f7bc917ab9bfa0b303ddfa1d2))
* **review:** reuse validated navigation replies ([#420](https://github.com/arm/metis/issues/420)) ([8bb0582](https://github.com/arm/metis/commit/8bb0582c94e7d803611d5725003b3e703eb20a3f))
* **review:** skip unused SARIF patch summaries ([#421](https://github.com/arm/metis/issues/421)) ([871c15f](https://github.com/arm/metis/commit/871c15f980e6412c1105eb933162f7cd2a4ac510))
* **triage:** refill bounded finding jobs ([#423](https://github.com/arm/metis/issues/423)) ([92a410e](https://github.com/arm/metis/commit/92a410ee918411c8f32d6bb84676882faedafa01))

## [2.1.0](https://github.com/arm/metis/compare/metis-v2.0.0...metis-v2.1.0) (2026-11-30)


### Features

* **index:** accept explicit input inventories ([#389](https://github.com/arm/metis/issues/389)) ([221da89](https://github.com/arm/metis/commit/221da898af1ed77cf72b9b3b6d86edc6efa66b14))
* **review:** improve state and resource discovery guidance ([#380](https://github.com/arm/metis/issues/380)) ([a607518](https://github.com/arm/metis/commit/a607518cf3baf35d5078e3eef826cc806a11fb78))


### Bug Fixes

* **bedrock:** support Fable structured reviews ([#404](https://github.com/arm/metis/issues/404)) ([da2311d](https://github.com/arm/metis/commit/da2311d0dcaa4f3e25f55737cc1fd70d6245c26b))
* **ci:** replace retired macOS 14 runners ([#383](https://github.com/arm/metis/issues/383)) ([c81e53d](https://github.com/arm/metis/commit/c81e53daee9b51c503c6407b4e726c0bd9e3a449))
* **dev:** isolate commit hooks from full-suite coverage ([#403](https://github.com/arm/metis/issues/403)) ([084068c](https://github.com/arm/metis/commit/084068cb3fcf12833f3ce60d582d70199f94f66b))
* **index:** preserve static notebook source and identity ([#386](https://github.com/arm/metis/issues/386)) ([9f7e7fa](https://github.com/arm/metis/commit/9f7e7fa821bf67fe807aa00ddaf360df0e621aaa))
* **llm:** enforce structured final responses after tool use ([#378](https://github.com/arm/metis/issues/378)) ([2a2fc0d](https://github.com/arm/metis/commit/2a2fc0d82e5a7ae6d7acbbd1b3cf0db66e8bf00a))
* **navigation:** respect compilation profiles during source lookup ([#384](https://github.com/arm/metis/issues/384)) ([1e78877](https://github.com/arm/metis/commit/1e78877918927d46ff7df817db672d742a22f220))
* **plugins:** use the SystemVerilog grammar for .sv files ([#396](https://github.com/arm/metis/issues/396)) ([0fdf8a8](https://github.com/arm/metis/commit/0fdf8a8fd16a0525172794ad6d38d91b54bf4ae3))
* **postgres:** await async vector store close ([#397](https://github.com/arm/metis/issues/397)) ([e279bee](https://github.com/arm/metis/commit/e279bee9ca1d9d88b345bd1dec72b2044c9f324f))
* **providers:** preserve reasoning effort and access programs ([#394](https://github.com/arm/metis/issues/394)) ([58bef83](https://github.com/arm/metis/commit/58bef834b7f21cf1d49d6fe9691b59b19f9f7a5e))
* **review:** expose incomplete deduplication outcomes ([#387](https://github.com/arm/metis/issues/387)) ([67fdd71](https://github.com/arm/metis/commit/67fdd71988e3f1cb5df3c20d2f1ed18f2ae48271))
* **review:** propagate checkpoint write failures ([#395](https://github.com/arm/metis/issues/395)) ([b383235](https://github.com/arm/metis/commit/b38323546de416fbbd2d97d84b8451a8cd6ceb4d))
* **review:** retry smaller chunks after navigation overflow ([#390](https://github.com/arm/metis/issues/390)) ([eb42c43](https://github.com/arm/metis/commit/eb42c43d2d9d89fcd028f41be86072315f6a1032))
* **review:** review source files that are not valid UTF-8 ([#382](https://github.com/arm/metis/issues/382)) ([47737bb](https://github.com/arm/metis/commit/47737bb59f364974c4d613f50cf4abe553d44c57))
* **threat-model:** report incomplete initialization ([#388](https://github.com/arm/metis/issues/388)) ([9e0449a](https://github.com/arm/metis/commit/9e0449a7b33cce42a62cdc948c7863450091aa7c))
* **triage:** propagate checkpoint write failures ([#385](https://github.com/arm/metis/issues/385)) ([6393fa9](https://github.com/arm/metis/commit/6393fa9c5941070812886aafb4a0066cb83137f2))


### Performance Improvements

* **triage:** reuse validated navigation verdicts by default ([#410](https://github.com/arm/metis/issues/410)) ([5674f6a](https://github.com/arm/metis/commit/5674f6a5c907a340029026f0e535ea5562f4fc13))

## [2.0.0](https://github.com/arm/metis/compare/metis-v1.5.0...metis-v2.0.0) (2026-10-30)


### ⚠ BREAKING CHANGES

* **engine:** Remove SarifLimits and the limits/sarif_limits arguments. Integrations must omit these arguments; external stages remain supported.

### Features

* **codegraph:** build profiled graphs during initialization ([#319](https://github.com/arm/metis/issues/319)) ([a0d01a3](https://github.com/arm/metis/commit/a0d01a315f410f403516cb5fa93fa81a95f9713c))
* **codegraph:** reduce review input tokens ([#300](https://github.com/arm/metis/issues/300)) ([a26dfda](https://github.com/arm/metis/commit/a26dfda48ebba493d4f34fe164470decbdcb3458))
* **codegraph:** strengthen deterministic reachability review ([#296](https://github.com/arm/metis/issues/296)) ([c7c2735](https://github.com/arm/metis/commit/c7c27359413c940cf3f0c23a73654952f228869a))
* **engine:** add execution node foundation ([#285](https://github.com/arm/metis/issues/285)) ([c2bfb29](https://github.com/arm/metis/commit/c2bfb29769812b093e769283113d9c41bc550519))
* **engine:** improve scan execution, progress, and recovery ([#309](https://github.com/arm/metis/issues/309)) ([eaa5c71](https://github.com/arm/metis/commit/eaa5c712eb631be7525d47efda4e88f315714911))
* **execution:** modularize execution graph ([#290](https://github.com/arm/metis/issues/290)) ([cafa73f](https://github.com/arm/metis/commit/cafa73feacd892be62044e7c008a2e92d0fc5b75))
* **execution:** support per-node LLM models ([#310](https://github.com/arm/metis/issues/310)) ([6cb0085](https://github.com/arm/metis/commit/6cb0085c8ede8e383052275819b11929c935e97f))
* **memory:** add advisory git-history context ([#283](https://github.com/arm/metis/issues/283)) ([5925e4d](https://github.com/arm/metis/commit/5925e4dafd5473ee092d96840f298e2bf3242324))
* **memory:** apply threat-model context to review and triage ([#282](https://github.com/arm/metis/issues/282)) ([6153ea0](https://github.com/arm/metis/commit/6153ea0beb2301be6ccd92f8bb683fcd9e7abfd1))
* **memory:** initialize threat-model repository memory ([#281](https://github.com/arm/metis/issues/281)) ([49d6f5a](https://github.com/arm/metis/commit/49d6f5a6730a9df118c3b9f341e8f32668b4df8c))
* **output:** stream JSON and SARIF reports ([#371](https://github.com/arm/metis/issues/371)) ([548f989](https://github.com/arm/metis/commit/548f989073a749586b0ecba4deb8c078aae4b98f))
* **plugins:** add AArch64 assembly .hs extension ([#266](https://github.com/arm/metis/issues/266)) ([e5320d7](https://github.com/arm/metis/commit/e5320d77ea02db3e9a078c24f4e67b25f0948640))
* **plugins:** add generic language fallback ([#373](https://github.com/arm/metis/issues/373)) ([c93bc8f](https://github.com/arm/metis/commit/c93bc8f0960246233be0b7a145a6a00db2bf3a3d))
* **plugins:** add Perl language support ([#318](https://github.com/arm/metis/issues/318)) ([dee5432](https://github.com/arm/metis/commit/dee54326f3696518f6b94164fdede578537253cb))
* **prompts:** externalize engine prompt resources ([#284](https://github.com/arm/metis/issues/284)) ([4d52b9d](https://github.com/arm/metis/commit/4d52b9da17decb25e0a61ce9a9dfb8eb6108adf9))
* Qdrant Vector Search ([#291](https://github.com/arm/metis/issues/291)) ([933ca31](https://github.com/arm/metis/commit/933ca312ecf2bc03ef5f24cc192e5f5a00332e03))
* **review:** improve C/C++ discovery with scoped navigation ([#333](https://github.com/arm/metis/issues/333)) ([ed49e6f](https://github.com/arm/metis/commit/ed49e6f5fe4d7525eebfc9cdcedf325d39661d65))
* **runlog:** add explainable workflow tracing for CLI and engine runs ([#292](https://github.com/arm/metis/issues/292)) ([ea6b4ed](https://github.com/arm/metis/commit/ea6b4edc5cdd0af4f17c2a0e8a55834c4376434c))
* **stages:** support external execution stages ([3d94992](https://github.com/arm/metis/commit/3d9499271b415d9818b80b7415d54a2c51397a4b))


### Bug Fixes

* Fix:  ([403e1e1](https://github.com/arm/metis/commit/403e1e1cd49da7b8462522c295eebe17267dc7fa))
* **c-family:** avoid tree-sitter native crashes ([#375](https://github.com/arm/metis/issues/375)) ([6a24aef](https://github.com/arm/metis/commit/6a24aef91ab9a1564a450b665c5036c5cdf65f0e))
* **c-family:** preserve language context in shared headers ([#363](https://github.com/arm/metis/issues/363)) ([db5fed4](https://github.com/arm/metis/commit/db5fed4886b2b970e80ecf7afcb58a64286e9aa0))
* **checkpoints:** preserve review checkpoint on transient write errors ([#312](https://github.com/arm/metis/issues/312)) ([e0d8dea](https://github.com/arm/metis/commit/e0d8deaaad5abef5e3219ced373713ec5cd43fc7))
* **checkpoints:** skip unparseable rows instead of discarding all ([#313](https://github.com/arm/metis/issues/313)) ([4263238](https://github.com/arm/metis/commit/4263238fdd8bffc26b89c2080e8287ed8f1fe556))
* **codegraph:** distinguish warnings in progress summaries ([#348](https://github.com/arm/metis/issues/348)) ([169344a](https://github.com/arm/metis/commit/169344a3b1dc71499cf7428b7485da68297c4a73))
* **config:** require explicit configuration files ([#350](https://github.com/arm/metis/issues/350)) ([a9f9bdb](https://github.com/arm/metis/commit/a9f9bdbc9b0ee5c511e32c526fdbdd33719d0ace))
* **core:** harden indexing, execution and persistence ([#320](https://github.com/arm/metis/issues/320)) ([bb9f12d](https://github.com/arm/metis/commit/bb9f12d1652083522c83af5eacc8132c623636ae))
* **core:** stabilize YAML configuration and execution contracts ([#322](https://github.com/arm/metis/issues/322)) ([4742297](https://github.com/arm/metis/commit/4742297194c1b77e9405e1d7a683aac2ff59f569))
* **engine:** honor cancellation and avoid repeated graph work ([#360](https://github.com/arm/metis/issues/360)) ([6b9de1d](https://github.com/arm/metis/commit/6b9de1d37ef48971ae4c23d4008fa6ba8450adc4))
* **engine:** serialize review graph lazy initialization ([#314](https://github.com/arm/metis/issues/314)) ([ad7c127](https://github.com/arm/metis/commit/ad7c127e975091c33137864e6e910aea3be81414))
* **index:** normalize NUL content before embedding and storage ([#347](https://github.com/arm/metis/issues/347)) ([a3ef217](https://github.com/arm/metis/commit/a3ef21735e6a09be3e6315e645ac924074f3a704))
* keep llama.cpp embedding inputs as text ([#317](https://github.com/arm/metis/issues/317)) ([fa46783](https://github.com/arm/metis/commit/fa46783f54c5d9d771ce7471ea9243e0657893e1)), closes [#247](https://github.com/arm/metis/issues/247)
* **openai:** astra provider dependencies ([#334](https://github.com/arm/metis/issues/334)) ([9eff201](https://github.com/arm/metis/commit/9eff201e6abaeb0056be3849c66b839b30314eb6))
* **openai:** omit temperature for all gpt-6 models ([#339](https://github.com/arm/metis/issues/339)) ([9d43a66](https://github.com/arm/metis/commit/9d43a66192fd9794f0ac2c3e5acf8bbfe1728ad2))
* **plugins:** restore Solidity manifest ([#301](https://github.com/arm/metis/issues/301)) ([36d495c](https://github.com/arm/metis/commit/36d495c6ba99c521193a3e1571091245e2598199))
* **postgres:** initialize vector stores before concurrent queries ([#335](https://github.com/arm/metis/issues/335)) ([193fe52](https://github.com/arm/metis/commit/193fe52594bd16fe1f0730b2ac719a146d632dd7))
* **reachability:** bound finding annotation resource use ([#331](https://github.com/arm/metis/issues/331)) ([2ab4595](https://github.com/arm/metis/commit/2ab45959d4723ef1ddae43f3fbdd8ca0e79d53bc))
* **review:** confine source reads to the codebase ([#364](https://github.com/arm/metis/issues/364)) ([aede7b9](https://github.com/arm/metis/commit/aede7b9d1614f93baea0d90c35e7af011f5a3fe4))
* **review:** reject token-limited and missing model output ([#359](https://github.com/arm/metis/issues/359)) ([81d92ea](https://github.com/arm/metis/commit/81d92eae2a9e0e0868cf43faa37fd34adbc836d6))
* **review:** treat tokenizer markers as ordinary text ([#328](https://github.com/arm/metis/issues/328)) ([70bcd4b](https://github.com/arm/metis/commit/70bcd4b46c35567db396a059d10c88f60bd28cc9))
* **sarif:** bound and validate external-stage reports ([#325](https://github.com/arm/metis/issues/325)) ([15271e1](https://github.com/arm/metis/commit/15271e19636c3564c57c53f111d4fa89cced4587))
* **triage:** checkpoint per finding during parallel classification ([#311](https://github.com/arm/metis/issues/311)) ([985ad22](https://github.com/arm/metis/commit/985ad22acd62014e6d5bb496f3f5429486dafd6e))
* **triage:** simplify decisions and verify source evidence ([#365](https://github.com/arm/metis/issues/365)) ([a081692](https://github.com/arm/metis/commit/a081692e0c6ba868c074a3d97aa9af87f52f87f1))
* **triage:** stop repeated tool retries ([#297](https://github.com/arm/metis/issues/297)) ([eb74b70](https://github.com/arm/metis/commit/eb74b704ca004e883f0823f99cd25dde98fad292))
* **workflows:** improve reliability and reporting ([#366](https://github.com/arm/metis/issues/366)) ([afa24fc](https://github.com/arm/metis/commit/afa24fc9120533859cf853a76c99e8e7cfdf46e3))


### Performance Improvements

* **codegraph:** parallelize parsing within node worker limits ([#376](https://github.com/arm/metis/issues/376)) ([ad4be78](https://github.com/arm/metis/commit/ad4be78bd2fce099959691cc5b95717f676f35d0))
* **codegraph:** speed up graph merging and C call resolution ([#357](https://github.com/arm/metis/issues/357)) ([8bdfac0](https://github.com/arm/metis/commit/8bdfac04c1eda5ed6eb84be40744887d80ebdcee))
* **engine:** reuse review analysis and deduplication schemas ([#361](https://github.com/arm/metis/issues/361)) ([848f743](https://github.com/arm/metis/commit/848f7436b5eee156f5347d8152f26ca0fab0d710))
* **reachability:** avoid repeated source chunk tokenization ([#372](https://github.com/arm/metis/issues/372)) ([e647084](https://github.com/arm/metis/commit/e647084e754e61f76375fbefbc22758ae90d928b))
* **repository:** reuse compiled review scope patterns ([#349](https://github.com/arm/metis/issues/349)) ([ccd351b](https://github.com/arm/metis/commit/ccd351bbef9a9a95257260180c742391ccae017f))


### Documentation

* **agents:** add contributor guidance ([#323](https://github.com/arm/metis/issues/323)) ([541f94b](https://github.com/arm/metis/commit/541f94b3409b04a2248286594494a30a29dadc20))


### Code Refactoring

* **engine:** simplify validation and review workflows ([#367](https://github.com/arm/metis/issues/367)) ([d864563](https://github.com/arm/metis/commit/d864563eb8c2022fdc67d175a4ae2a77a0115f3c))

## [1.5.0](https://github.com/arm/metis/compare/metis-v1.4.0...metis-v1.5.0) (2026-07-02)


### Features

* **cli:** Add dir_review CLI Command ([#249](https://github.com/arm/metis/issues/249)) ([df85deb](https://github.com/arm/metis/commit/df85deb9e1e35dc5bbf90235549f82add1e137c6))
* **cli:** make index-backed retrieval opt-in ([#220](https://github.com/arm/metis/issues/220)) ([b095e88](https://github.com/arm/metis/commit/b095e88be2b998937aaf02bb693a1b7675fe89a6))
* **config:** add custom config file CLI option ([#246](https://github.com/arm/metis/issues/246)) ([224fb44](https://github.com/arm/metis/commit/224fb44ef525d8d5172bcc173962cbd53e03be05))
* **csharp:** add C#/.NET support ([#245](https://github.com/arm/metis/issues/245)) ([c12b086](https://github.com/arm/metis/commit/c12b0869c3f6d6ed2defefbfd44a7db52bfd8a7c))
* **devcontainer:** Add Devcontainer Support ([#248](https://github.com/arm/metis/issues/248)) ([6ec3235](https://github.com/arm/metis/commit/6ec323568cfc2f856c81eb57fb1fcb77ee3cd3e7))
* **engine:** CodeAnchor/SourceMap for deterministic line attribution ([#230](https://github.com/arm/metis/issues/230)) ([469990c](https://github.com/arm/metis/commit/469990c79844be869805095428aaa38d3cc599b5))
* **java:** Add Java/Kotlin support ([#241](https://github.com/arm/metis/issues/241)) ([a97d856](https://github.com/arm/metis/commit/a97d85613bd102ae9acbb4960ff3735e1b7c72d0))
* **memory:** Add memory backend ([#260](https://github.com/arm/metis/issues/260)) ([c4e3cce](https://github.com/arm/metis/commit/c4e3cce1abd4d8eaf5e5aa864b49397e4aefbde0))
* **pgvector:** support pgvector halfvec indexes ([#258](https://github.com/arm/metis/issues/258)) ([2437b51](https://github.com/arm/metis/commit/2437b51b22990be6fe44e316e2943d7ee9f2a143))
* **providers:** add Anthropic, Gemini, Bedrock, Bedrock Mantle; decouple embedding provider ([#234](https://github.com/arm/metis/issues/234)) ([e0527b6](https://github.com/arm/metis/commit/e0527b65ecf0ea55f090d46f8ed472da527d2106))
* **providers:** configurable LLM retries ([#239](https://github.com/arm/metis/issues/239)) ([dfa1578](https://github.com/arm/metis/commit/dfa15788100aabe4d09ba080f8337e24ba1fb5d4))
* **rag:** use LangChain answer retrievers ([476bd8f](https://github.com/arm/metis/commit/476bd8f363d2c7bfac6d2e35517888542f0b2399))
* **rag:** use LangChain retrievers for indexed answers ([#226](https://github.com/arm/metis/issues/226)) ([476bd8f](https://github.com/arm/metis/commit/476bd8f363d2c7bfac6d2e35517888542f0b2399))
* **reachability:** Add tree-sitter C/C++ reachability review ([#199](https://github.com/arm/metis/issues/199)) ([2cfaa4c](https://github.com/arm/metis/commit/2cfaa4cf1f8a4007b869581c00f64dd6cb700fe4))
* **tools:** add engine tool selection ([#223](https://github.com/arm/metis/issues/223)) ([b3ce47d](https://github.com/arm/metis/commit/b3ce47d36318ecac5292bdf6a3e4d95c008565a9))
* **tools:** Expose index as a configurable model tool ([#236](https://github.com/arm/metis/issues/236)) ([8d4d7ef](https://github.com/arm/metis/commit/8d4d7ef3e2b9e2e8077cb82dedcb25303b9ffb1d))


### Bug Fixes

* **providers:** provider-aware token counting ([#255](https://github.com/arm/metis/issues/255)) ([9d7926a](https://github.com/arm/metis/commit/9d7926a7685bdb85acdd7169a81ec3e61497d0e4))


### Documentation

* add AArch64 Assembly to supported languages ([#254](https://github.com/arm/metis/issues/254)) ([d08ea10](https://github.com/arm/metis/commit/d08ea106beec07325388da0a17211446f953d1f9))

## [1.4.0](https://github.com/arm/metis/compare/metis-v1.3.0...metis-v1.4.0) (2026-06-03)


### Features

* **cli:** add --ignore-index support ([#182](https://github.com/arm/metis/issues/182)) ([879b344](https://github.com/arm/metis/commit/879b344fc4967baf3c694b506feb2800bf0385ca))
* **plugins:** add AArch64 assembly support ([#204](https://github.com/arm/metis/issues/204)) ([b455b72](https://github.com/arm/metis/commit/b455b720dd4fccd11be439484724e5b4d5293359))
* **plugins:** Support plugin-owned wildcard source suffixes ([#195](https://github.com/arm/metis/issues/195)) ([be0a882](https://github.com/arm/metis/commit/be0a8828fe6be7f094f78449f04afda8aa3d3677))
* **refactor:** decouple engine workflows and centralize tool policies ([#180](https://github.com/arm/metis/issues/180)) ([3c7a3bf](https://github.com/arm/metis/commit/3c7a3bf9c0c1c69ade73716c22f26de519f0233f))
* **usage:** Add token usage tracking ([#179](https://github.com/arm/metis/issues/179)) ([11eea95](https://github.com/arm/metis/commit/11eea95d1db96d76d19dc8b391cfdeac65954a1d))
* **verilog:** Add Verilog support ([#168](https://github.com/arm/metis/issues/168)) ([a457783](https://github.com/arm/metis/commit/a45778318a6b8870b87ee5efb229116a5549a53d))


### Bug Fixes

* **chroma:** serialize local store and query engine initialization ([#171](https://github.com/arm/metis/issues/171)) ([a74d5cf](https://github.com/arm/metis/commit/a74d5cf68ffb8dba48a60ee9e394cf41e0e25e2e))
* **config:** Fix CLI version handling and validate provider configuration ([#200](https://github.com/arm/metis/issues/200)) ([15d09f0](https://github.com/arm/metis/commit/15d09f05d14b9d99ef9643e7f6159f3b15293eb0))
* **config:** Support metis.yml config fallback ([#183](https://github.com/arm/metis/issues/183)) ([9af12b3](https://github.com/arm/metis/commit/9af12b32981153e13c7fe3e06bf3ba0ddb70eb43))
* **config:** support OpenAI custom base URL ([#210](https://github.com/arm/metis/issues/210)) ([2f3d5f0](https://github.com/arm/metis/commit/2f3d5f0983ec6d1ef19f421cfc7906c8db6bb3f9))
* **index:** Exclude broken symlinks while indexing ([#196](https://github.com/arm/metis/issues/196)) ([c2a0934](https://github.com/arm/metis/commit/c2a0934f947a1e040994e88b7f1696b5a9a97974))
* **metisignore:** support allowlist patterns consistently ([#181](https://github.com/arm/metis/issues/181)) ([cc42aba](https://github.com/arm/metis/commit/cc42abaf995f9a4eb5aef5a9d3e237310e73764e))
* **providers:** use Responses API for OpenAI model paths ([#206](https://github.com/arm/metis/issues/206)) ([8726024](https://github.com/arm/metis/commit/872602497fb81cf10a826c3186f0e06e6918820b))
* **review:** skip patch summaries when review_patch finds no issues ([#187](https://github.com/arm/metis/issues/187)) ([a771dc6](https://github.com/arm/metis/commit/a771dc62c746e98187c6411e9f5da5e956841d0e))
* **tree-sitter:** Fix parser compatibility in triage and indexing ([#201](https://github.com/arm/metis/issues/201)) ([3747cc2](https://github.com/arm/metis/commit/3747cc2d5d5c3bb284c1d121f3215e63d8910c9a))
* **triage:** avoid cross-thread drops of tree-sitter native nodes ([#208](https://github.com/arm/metis/issues/208)) ([d12208a](https://github.com/arm/metis/commit/d12208ae1556c24f3a7a89581b1255ff716109be))
* **triage:** Prevent triage grep drift across environments ([#186](https://github.com/arm/metis/issues/186)) ([7ec8023](https://github.com/arm/metis/commit/7ec80230b879423e6a6b36a67a043c9185da1a6a))


### Documentation

* improve adding-new-provider.md ([#216](https://github.com/arm/metis/issues/216)) ([ffb00ba](https://github.com/arm/metis/commit/ffb00ba8bf81aa9b5f978b34f02c619dabea6411))
* ollama: recommend llama3.1:8b chat model ([#212](https://github.com/arm/metis/issues/212)) ([613c898](https://github.com/arm/metis/commit/613c898859cb6795a0d43514d10ccab5e2841994))
* ollama: recommend nomic-embed-text:v1.5 embedding model ([#211](https://github.com/arm/metis/issues/211)) ([759b61d](https://github.com/arm/metis/commit/759b61d77ebb486a79c203deffb00bffde3a5c7f))

## [1.3.0](https://github.com/arm/metis/compare/metis-v1.2.0...metis-v1.3.0) (2026-03-09)


### Features

* Add Dockerfile ([#135](https://github.com/arm/metis/issues/135)) ([844c272](https://github.com/arm/metis/commit/844c272f29141b3e7fbd94f2ef8a34e072a284be))
* php, javascript plugins ([#126](https://github.com/arm/metis/issues/126)) ([fba160d](https://github.com/arm/metis/commit/fba160dde31732a408cf47f6b46d98b1629a61b1))
* **sarif:** update SARIF to store resoning ([#133](https://github.com/arm/metis/issues/133)) ([71c25da](https://github.com/arm/metis/commit/71c25da9bce3ad41c8ab041b7cc0faf5cabb7290))
* Set review_code include/exclude paths in config file ([#130](https://github.com/arm/metis/issues/130)) ([4f2e701](https://github.com/arm/metis/commit/4f2e70178d00bd2b9358e5efd2c98e7bbfc243a5))
* **triage:** Add triage analyzers and refactor plugin capability wiring ([#165](https://github.com/arm/metis/issues/165)) ([2e0bc91](https://github.com/arm/metis/commit/2e0bc91311d3c8b5ca960bc129745a82405dcceb))
* **triage:** Add triage CLI integration, docs, and tests ([#166](https://github.com/arm/metis/issues/166)) ([e01c195](https://github.com/arm/metis/commit/e01c195b72ee7196b2d4be4957ab826467023233))
* **triage:** Add triage engine, graph pipeline, and SARIF core ([#164](https://github.com/arm/metis/issues/164)) ([2e90b5e](https://github.com/arm/metis/commit/2e90b5edeaee03ad6dec9dc4a68c1f98cac7ba42))
* **vec-store:** Harden vector-store lifecycle and query-engine reuse ([a938b1b](https://github.com/arm/metis/commit/a938b1bf92205bf3e4f2d9971116681a1f4ec685))


### Bug Fixes

* **docs:** recommend llama3.1 ([#117](https://github.com/arm/metis/issues/117)) ([2bf263d](https://github.com/arm/metis/commit/2bf263d75c2d931c0ae1e18912d034ee9b4d1862))
* **docs:** Typo in metis yaml extension ([#132](https://github.com/arm/metis/issues/132)) ([58a5400](https://github.com/arm/metis/commit/58a5400cfdc146f0617f4335da493413eaa21df6))
* extract JSON object/array from mixed LLM responses ([#138](https://github.com/arm/metis/issues/138)) ([#139](https://github.com/arm/metis/issues/139)) ([ef68de6](https://github.com/arm/metis/commit/ef68de6f637e4081079183144a49f306a0b2d848))
* **metisignore:** Use .metisignore in review_patch command ([#152](https://github.com/arm/metis/issues/152)) ([f89d7fe](https://github.com/arm/metis/commit/f89d7fe426399552cdb353b83f34486f1ed4aa7f))
* **plugin:** add validations to llm security prompt ([#110](https://github.com/arm/metis/issues/110)) ([6fde583](https://github.com/arm/metis/commit/6fde583e09d1242efae6dc790969f63e689afb99))
* **sarif:** Correctly assign fields ([c8d656a](https://github.com/arm/metis/commit/c8d656a4da5ce80a700b9336444eb40b3a9b4730))
* **sarif:** Correctly assign fields ([aafec68](https://github.com/arm/metis/commit/aafec682a7cd479d683f2693872cc5f74514be62))
* save output to file in ask ([#131](https://github.com/arm/metis/issues/131)) ([5c4a713](https://github.com/arm/metis/commit/5c4a713ca816f48380e58b4d9fc3999a52f4bedd))

## [1.2.0](https://github.com/arm/metis/compare/metis-v1.1.0...metis-v1.2.0) (2025-12-02)


### Features

* **main:** add metisignore option ([#105](https://github.com/arm/metis/issues/105)) ([2465b2a](https://github.com/arm/metis/commit/2465b2a072d1e63b86b164724a838719c16a6e9e))


### Bug Fixes

* **ollama:** add default api_key for ollama langchain ([#100](https://github.com/arm/metis/issues/100)) ([c16ecc2](https://github.com/arm/metis/commit/c16ecc20daf26aa22700ccec6b013c89655cf84f))


### Documentation

* **README:** Adds a table of supported languages ([#98](https://github.com/arm/metis/issues/98)) ([3c13bae](https://github.com/arm/metis/commit/3c13bae414895e38aa494045673b22ccee6cfaaf))

## [1.1.0](https://github.com/arm/metis/compare/metis-v1.0.0...metis-v1.1.0) (2025-11-27)


### Features

* **main:** add go plugin ([#96](https://github.com/arm/metis/issues/96)) ([6f037db](https://github.com/arm/metis/commit/6f037db42c93740edb4112eb77d1f141a6650d8e))

## [1.0.0](https://github.com/arm/metis/compare/metis-v0.8.1...metis-v1.0.0) (2025-11-20)


### ⚠ BREAKING CHANGES

* local models with vLLM and Ollama support ([#89](https://github.com/arm/metis/issues/89))

### Features

* local models with vLLM and Ollama support ([#89](https://github.com/arm/metis/issues/89)) ([aaea0c8](https://github.com/arm/metis/commit/aaea0c87e45fb4b9d32229eeded4c1c19b43df74))

## [0.8.1](https://github.com/arm/metis/compare/metis-v0.8.0...metis-v0.8.1) (2025-11-18)


### Bug Fixes

* **vector:** Fix vector backend not properly propagating llm provider ([#81](https://github.com/arm/metis/issues/81)) ([91852d3](https://github.com/arm/metis/commit/91852d3d7a092a18f992b01794bdedebe6c5944b))

## [0.8.0](https://github.com/arm/metis/compare/metis-v0.7.0...metis-v0.8.0) (2025-11-18)


### Features

* **plugins:** add Solidity support (.sol) ([#82](https://github.com/arm/metis/issues/82)) ([b649919](https://github.com/arm/metis/commit/b649919ca347b2fc9b32f2d555412c61c7d16b51))

## [0.7.0](https://github.com/arm/metis/compare/metis-v0.6.0...metis-v0.7.0) (2025-11-05)


### Features

* **graph:** Use structured output ([3c4d06a](https://github.com/arm/metis/commit/3c4d06a3e463118ed61651c5e6e2061e5af1c760))
* **graph:** Use sturctured output ([e9fa60b](https://github.com/arm/metis/commit/e9fa60bb9c46ec834ec5dacc74a8395623154166))

## [0.6.0](https://github.com/arm/metis/compare/metis-v0.5.1...metis-v0.6.0) (2025-10-28)


### Features

* **graph:** introduce LangGraph ([#73](https://github.com/arm/metis/issues/73)) ([78a144f](https://github.com/arm/metis/commit/78a144f35ac1fd09b37ee632ff55bd9a7f798358))

## [0.5.1](https://github.com/arm/metis/compare/metis-v0.5.0...metis-v0.5.1) (2025-10-24)


### Bug Fixes

* **ci:** configure release-please for tag-only GitHub releases ([17a4e4e](https://github.com/arm/metis/commit/17a4e4e85ffcc682d35cb808f7caf3101cfb6a11))
* **ci:** configure release-please for tag-only GitHub releases ([2122bce](https://github.com/arm/metis/commit/2122bce4cab6ca7fedc4b2d7c344bda46de94c0a))
* **ci:** Use googleapis action and fix manifest issue ([#67](https://github.com/arm/metis/issues/67)) ([ca8cc72](https://github.com/arm/metis/commit/ca8cc72fe926aad45a32b88b8884b1f95da6f591))
* **ci:** Use token for actions ([#68](https://github.com/arm/metis/issues/68)) ([bc32431](https://github.com/arm/metis/commit/bc32431b43238c385766c8ab0d4ddcc2ab895f61))
