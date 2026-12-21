import readings from './reading.json';

export const READINGS = readings;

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
    entry.append(label, `${item.citation} `, link, `. ${item.note}`);
    list.append(entry);
  }
  section.append(heading, intro, list);
  return section;
}
