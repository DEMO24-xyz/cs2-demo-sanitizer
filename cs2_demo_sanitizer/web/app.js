'use strict';

const form = document.querySelector('#scrub-form');
const signedUrl = document.querySelector('#signed-url');
const frame = document.querySelector('#download-frame');
let submitted = false;

function showError() {
  signedUrl.setCustomValidity('Download failed.');
  signedUrl.reportValidity();
  signedUrl.setCustomValidity('');
}

form.addEventListener('submit', (event) => {
  submitted = false;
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
  submitted = true;
});

frame.addEventListener('load', () => {
  if (!submitted) return;
  try {
    const body = frame.contentDocument.body;
    const text = (body.querySelector('pre') || body).textContent;
    const detail = JSON.parse(text);
    if (!detail || typeof detail.error !== 'string') return;
    showError();
    submitted = false;
  } catch (_) {
    // An attachment does not expose its contents here; browser downloads show its status.
  }
});
