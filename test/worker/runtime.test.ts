import { describe, expect, it } from "vitest";

import { PQ_ALGORITHMS } from "../../packages/core/index.js";

describe("workerd post-quantum WebCrypto runtime", () => {
  it("supports native ML-DSA-65 and ML-KEM-768 with webcrypto_modern_algorithms", async () => {
    const dsaPair = (await crypto.subtle.generateKey(
      PQ_ALGORITHMS.signing as unknown as AlgorithmIdentifier,
      true,
      ["sign", "verify"],
    )) as CryptoKeyPair;
    expect(dsaPair.publicKey.type).toBe("public");
    expect(dsaPair.privateKey.type).toBe("private");

    const kemPair = (await crypto.subtle.generateKey(
      PQ_ALGORITHMS.kem as unknown as AlgorithmIdentifier,
      true,
      ["encapsulateBits", "decapsulateBits"] as unknown as KeyUsage[],
    )) as CryptoKeyPair;
    expect(kemPair.publicKey.type).toBe("public");
    expect(kemPair.privateKey.type).toBe("private");
  });
});
