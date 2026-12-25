import { getEncoding, getEncodingNameForModel } from 'js-tiktoken';

// RC6 model-specific tokenization.
//
// Models whose BPE encoding is known (OpenAI tiktoken encodings, bundled by js-tiktoken)
// are counted exactly. Every other model falls back to the documented UTF-8 bytes / 4
// estimate and says so: `exact: false`. Nothing here claims to tokenize a local model
// exactly; that needs the model's own tokenizer.
const ENCODINGS = new Map();
function encodingFor(name) {
  if (!ENCODINGS.has(name)) ENCODINGS.set(name, getEncoding(name));
  return ENCODINGS.get(name);
}

// Explicit map for the encodings we ship. Anything not listed uses the estimate.
const MODEL_ENCODINGS = {
  'gpt-4o': 'o200k_base', 'gpt-4o-mini': 'o200k_base', 'o200k_base': 'o200k_base',
  'gpt-4': 'cl100k_base', 'gpt-4-turbo': 'cl100k_base', 'gpt-3.5-turbo': 'cl100k_base',
  'text-embedding-3-small': 'cl100k_base', 'text-embedding-3-large': 'cl100k_base',
  'cl100k_base': 'cl100k_base'
};

export function encodingForModel(model) {
  if (typeof model !== 'string' || !model.trim()) return null;
  const key = model.trim().toLowerCase();
  if (MODEL_ENCODINGS[key]) return MODEL_ENCODINGS[key];
  try { return getEncodingNameForModel(key) ?? null; } catch { return null; }
}

export function countTokensForModel(text, model) {
  const value = String(text ?? '');
  const encoding = encodingForModel(model);
  if (encoding) {
    try {
      return { tokens: encodingFor(encoding).encode(value).length,
        method: 'tiktoken:' + encoding, exact: true, model: model ?? null };
    } catch { /* fall through to the estimate */ }
  }
  return { tokens: Math.ceil(Buffer.byteLength(value, 'utf8') / 4),
    method: 'utf8-bytes/4-estimate', exact: false, model: model ?? null };
}

export function countTokensForModelDetailed(text, model) {
  const exact = countTokensForModel(text, model);
  const estimate = Math.ceil(Buffer.byteLength(String(text ?? ''), 'utf8') / 4);
  return { ...exact, estimate, difference: exact.tokens - estimate };
}
