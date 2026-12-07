# Voxira Node.js / TypeScript SDK (`@voxira/sdk`)

Official JavaScript/TypeScript SDK for **Voxira Verify** — Voice Biometrics, Anti-Spoofing & Offline ES256 JWKS Verification (Node 18+).

## Install

```bash
npm install @voxira/sdk
```

## 5-Minute Express Integration

```JavaScript
import express from 'express';
import multer from 'multer';
import { VoxiraClient, voxiraJwtMiddleware } from '@voxira/sdk';

const app = express();
app.use(express.json());
const upload = multer({ storage: multer.memoryStorage() });

const voxira = new VoxiraClient({
  apiKey: process.env.VOXIRA_API_KEY,
  tenantId: process.env.VOXIRA_TENANT_ID, // e.g. dbk_...
});

app.get('/voice/words', async (req, res, next) => {
  try {
    res.json(await voxira.getAnchorWords(String(req.query.user_id || '')));
  } catch (e) { next(e); }
});

app.post('/voice/enroll', upload.array('files', 5), async (req, res, next) => {
  try {
    const out = await voxira.enroll({
      userId: req.body.user_id,
      clips: req.files.map(f => f.buffer),
      anchorWord1: req.body.anchor_word_1,
      anchorWord2: req.body.anchor_word_2,
      consent: true,
      captureMeta: req.body.capture_meta,
    });
    res.json(out);
  } catch (e) { next(e); }
});

app.post('/voice/challenge', async (req, res, next) => {
  try {
    res.json(await voxira.startChallenge(req.body.user_id));
  } catch (e) { next(e); }
});

app.post('/voice/verify', upload.single('file'), async (req, res, next) => {
  try {
    const out = await voxira.verify({
      challengeId: req.body.challenge_id,
      audio: req.file.buffer,
      captureMeta: req.body.capture_meta,
    });
    res.json(out);
  } catch (e) { next(e); }
});

// Protect any high-risk endpoint offline using Voxira's ES256 public JWKS
app.post('/payouts/approve', voxiraJwtMiddleware(voxira), (req, res) => {
  res.json({ approvedFor: req.voxira.sub, capture: req.voxira.capture_integrity });
});

app.listen(3000);
