# Hyperion Core

Hyperion Core is Lodestar Networks’ open source mobile network core software.

## Hyperion MME 1.3.0

The Mobility Management Entity handles LTE registration, paging, bearer signalling and mobility. Hyperion can serve several member networks from one MME. Each member can configure its own home subscriber server, serving network name and gateway policy. The Go daemon includes an operator web interface and Prometheus metrics.

- [Standalone Hyperion MME repository](https://github.com/lodestarnetworks/hyperion-mme)
- [MME source, build instructions and operator guide](mme/)
- [Comparison with VectorCore MME and Open5GS MME](mme/COMPARISON.md)
- [Integration with an existing LTE core](mme/docs/SERVING.md)

Lodestar’s MME code is available under the Apache License, Version 2.0. [Licence](LICENSE) · [Third-party notices](mme/third_party/vectorcore/NOTICE)
