import { expect, type Page } from '@playwright/test';

// Pinned publication metadata, independent of the page's rendering module.
const expectedText = "Further reading These references cover migration planning, ML-DSA and the certificate formats named in this demo. Inventory and migration planning. Dustin Moody, Ray Perlner, Andrew Regenscheid, Angela Robinson, David Cooper. Transition to Post-Quantum Cryptography Standards. NIST IR 8547, National Institute of Standards and Technology, 2026. doi:10.6028/NIST.IR.8547. The final report provides the transition context for the inventory and planning exhibits. Hybrid certificate: PQ signature. National Institute of Standards and Technology (US). Module-lattice-based digital signature standard. FIPS 204, National Institute of Standards and Technology (U.S.), 2024. doi:10.6028/NIST.FIPS.204. Defines ML-DSA, the PQ signature component used by the demo. X.509 certificate context. D. Cooper, S. Santesson, S. Farrell, S. Boeyen, R. Housley, W. Polk. Internet X.509 Public Key Infrastructure Certificate and Certificate Revocation List (CRL) Profile. RFC 5280, RFC Editor, 2008. doi:10.17487/RFC5280. Specifies X.509 certificates and certification-path validation. Composite ML-DSA certificate format. M. Ounsworth, J. Gray, M. Pala, J. Klaußner, S. Fluhrer. Composite Module-Lattice-Based Digital Signature Algorithm (ML-DSA) for Use in X.509 Public Key Infrastructure. RFC 10073, RFC Editor, 2026. doi:10.17487/RFC10073. Compare its certificate encoding with this demo’s JSON illustration.";
const dois = ["10.6028/NIST.IR.8547", "10.6028/NIST.FIPS.204", "10.17487/RFC5280", "10.17487/RFC10073"];

export async function expectFurtherReading(page: Page): Promise<void> {
  const section = page.locator('#further-reading');
  await expect(section).toHaveCount(1);
  await expect(section).toBeVisible();
  await expect(section.getByRole('heading', { name: 'Further reading', exact: true })).toBeVisible();
  await expect(section).toHaveText(expectedText, { useInnerText: true });
  expect(await section.evaluate((el) => el.closest('main, details, [hidden]') === null)).toBe(true);
  const links = section.getByRole('link');
  await expect(links).toHaveText(dois.map((doi) => `doi:${doi}`));
  for (const [index, doi] of dois.entries()) {
    await expect(links.nth(index)).toHaveAttribute('href', `https://doi.org/${doi}`);
  }
}
