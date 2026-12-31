'use strict';

const form = document.querySelector('#scrub-form');
const signedUrl = document.querySelector('#signed-url');
let nextFrame = 0;

function showError(code) {
  const message = code === 'capacity_unavailable'
    ? 'server at capacity'
    : 'Download failed.';
  signedUrl.setCustomValidity(message);
  signedUrl.reportValidity();
  signedUrl.setCustomValidity('');
}

form.addEventListener('submit', (event) => {
  const url = signedUrl.value;
  try {
    if (new URL(url).protocol !== 'https:' || url !== url.trim()) throw new Error();
  } catch (_) {
    event.preventDefault();
    signedUrl.setCustomValidity('Invalid URL.');
    signedUrl.reportValidity();
    signedUrl.setCustomValidity('');
    return;
  }

  const frame = document.createElement('iframe');
  frame.name = `download-frame-${++nextFrame}`;
  frame.title = 'Download response';
  frame.hidden = true;
  frame.addEventListener('load', () => {
    try {
      const body = frame.contentDocument.body;
      const text = (body.querySelector('pre') || body).textContent;
      const detail = JSON.parse(text);
      if (!detail || typeof detail.error !== 'string') return;
      showError(detail.error);
      clearTimeout(cleanupTimer);
      frame.remove();
    } catch (_) {
      // Attachments do not expose their contents, and the initial frame may be empty.
    }
  });
  document.body.appendChild(frame);
  form.target = frame.name;
  // Attachments may never fire load; allow the 10-minute processing limit plus grace.
  const cleanupTimer = setTimeout(() => frame.remove(), 12 * 60 * 1000);
});
