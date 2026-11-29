// Pure CommonJS / ESM-compatible runner for tests
import { readFileSync } from 'fs';
import { resolve } from 'path';

// Load compiled test or run test logic directly
import { redactPii, detectPii } from './src/pii.js';
import { evaluateRules } from './src/rules.js';
