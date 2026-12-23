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
  // The same intro sentence and markup as scripts/reading-sync.mjs writes into a static page.
  intro.textContent =
    'The research papers and specifications behind this lab: where each construction comes from, the attacks and analyses that test it, and the standards it follows. Each note says what that source adds to this lab.';
  const list = document.createElement('ul');
  list.setAttribute('role', 'list');
  for (const item of READINGS) {
    const entry = document.createElement('li');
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
