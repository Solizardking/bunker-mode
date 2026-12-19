# Vendored third-party code

These bundles are included so the demo page runs in the browser without a build step.
They keep their original MIT licences, which are reproduced below. They are not
covered by this repository's CLAWD Sovereign License.

| File | Source | Licence |
| --- | --- | --- |
| `mldsa.js` | [noble-post-quantum](https://github.com/paulmillr/noble-post-quantum) 0.8.0 (`@noble/post-quantum/ml-dsa.js`), bundled with esbuild | MIT |
| `blake3.js` | [noble-hashes](https://github.com/paulmillr/noble-hashes) 2.5.0 (`@noble/hashes` BLAKE3), bundled with esbuild | MIT |

`blake3.js` computes the TxV2 ID, `hex(BLAKE3("solana-tx-message-v1" || message))`.

## MIT License (noble-post-quantum, noble-hashes)

Copyright (c) 2024 Paul Miller (https://paulmillr.com)

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
