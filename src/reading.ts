export const READINGS = [
  {
    "authors": [
      "Dustin Moody",
      "Ray Perlner",
      "Andrew Regenscheid",
      "Angela Robinson",
      "David Cooper"
    ],
    "title": "Transition to Post-Quantum Cryptography Standards",
    "publisher": "National Institute of Standards and Technology",
    "year": 2026,
    "doi": "10.6028/NIST.IR.8547",
    "catalogId": "CL13074",
    "label": "Inventory and migration planning",
    "identifier": "NIST IR 8547",
    "note": "The final report provides the transition context for the inventory and planning exhibits."
  },
  {
    "authors": [
      ""
    ],
    "title": "Module-lattice-based digital signature standard",
    "publisher": "National Institute of Standards and Technology (U.S.)",
    "year": 2024,
    "doi": "10.6028/NIST.FIPS.204",
    "catalogId": "CL11488",
    "label": "Hybrid certificate: PQ signature",
    "identifier": "FIPS 204",
    "note": "Defines ML-DSA, the PQ signature component used by the demo."
  },
  {
    "authors": [
      "D. Cooper",
      "S. Santesson",
      "S. Farrell",
      "S. Boeyen",
      "R. Housley",
      "W. Polk"
    ],
    "title": "Internet X.509 Public Key Infrastructure Certificate and Certificate Revocation List (CRL) Profile",
    "publisher": "RFC Editor",
    "year": 2008,
    "doi": "10.17487/RFC5280",
    "catalogId": "CL21396",
    "label": "X.509 certificate context",
    "identifier": "RFC 5280",
    "note": "Specifies X.509 certificates and certification-path validation."
  },
  {
    "authors": [
      "M. Ounsworth",
      "J. Gray",
      "M. Pala",
      "J. Klaußner",
      "S. Fluhrer"
    ],
    "title": "Composite Module-Lattice-Based Digital Signature Algorithm (ML-DSA) for Use in X.509 Public Key Infrastructure",
    "publisher": "RFC Editor",
    "year": 2026,
    "doi": "10.17487/RFC10073",
    "catalogId": "CL30824",
    "label": "Composite ML-DSA certificate format",
    "identifier": "RFC 10073",
    "note": "Compare its certificate encoding with this demo’s JSON illustration."
  }
] as const;

export function citation(item: (typeof READINGS)[number]): string {
  return `${item.authors.join(', ')}. ${item.title}. ${item.identifier}, ${item.publisher}, ${item.year}.`;
}

export function buildFurtherReading(): HTMLElement {
  const section = document.createElement('section');
  section.id = 'further-reading';
  section.setAttribute('aria-labelledby', 'further-reading-title');
  const heading = document.createElement('h2');
  heading.id = 'further-reading-title';
  heading.textContent = 'Further reading';
  const intro = document.createElement('p');
  intro.textContent = 'These references cover migration planning, ML-DSA and the certificate formats named in this demo.';
  const list = document.createElement('ul');
  list.setAttribute('role', 'list');
  for (const item of READINGS) {
    const entry = document.createElement('li');
    entry.setAttribute('role', 'listitem');
    entry.dataset.paperId = item.catalogId;
    const label = document.createElement('strong');
    label.textContent = `${item.label}. `;
    const link = document.createElement('a');
    link.href = `https://doi.org/${item.doi}`;
    link.textContent = `doi:${item.doi}`;
    link.target = '_blank';
    link.rel = 'noopener noreferrer';
    entry.append(label, `${citation(item)} `, link, `. ${item.note}`);
    list.append(entry);
  }
  section.append(heading, intro, list);
  return section;
}
