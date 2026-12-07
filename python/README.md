# Voxira Python SDK (`voxira`)

Official Python client for **Voxira Verify** — cancelable voice biometrics, deepfake & virtual-mic anti-spoofing, and offline-verifiable ES256 `verification_jwt` tokens.

## Install

```bash
pip install voxira
```

Install directly from GitHub before PyPI release:

```bash
pip install "git+[https://github.com/ayomideawe88-droid/voxira-sdks.git#subdirectory=python](https://github.com/ayomideawe88-droid/voxira-sdks.git#subdirectory=python)"
```

## 5-Minute FastAPI Integration

```python
import os
from fastapi import Depends, FastAPI, File, Form, UploadFile
from voxira import AsyncVoxiraClient, require_voxira_jwt

app = FastAPI()
voxira = AsyncVoxiraClient(
    api_key=os.environ["VOXIRA_API_KEY"],
    tenant_id=os.environ.get("VOXIRA_TENANT_ID"),  # e.g. dbk_...
)

@app.get("/voice/words")
async def anchor_words(user_id: str):
    return await voxira.get_anchor_words(user_id)

@app.post("/voice/enroll")
async def enroll(
    user_id: str = Form(...),
    anchor_word_1: str = Form(...),
    anchor_word_2: str = Form(...),
    capture_meta: str = Form(""),
    files: list[UploadFile] = File(...),
):
    clips = [await f.read() for f in files]
    return await voxira.enroll(
        user_id=user_id,
        clips=clips,
        anchor_word_1=anchor_word_1,
        anchor_word_2=anchor_word_2,
        consent=True,
        capture_meta=capture_meta,
    )

@app.post("/voice/challenge")
async def challenge(user_id: str):
    return await voxira.start_challenge(user_id)

@app.post("/voice/verify")
async def verify(
    challenge_id: str = Form(...),
    capture_meta: str = Form(""),
    file: UploadFile = File(...),
):
    res = await voxira.verify(
        challenge_id=challenge_id,
        audio=await file.read(),
        capture_meta=capture_meta,
    )
    # When res["status"] == "PASS", issue your app session or return res["verification_jwt"]
    return res

@app.post("/payouts/approve")
async def approve_payout(
    claims: dict = Depends(require_voxira_jwt(voxira)),
):
    # Offline ES256 JWKS verification succeeded — claims["sub"] is the verified user_id
    return {"approved_for": claims["sub"], "capture": claims["capture_integrity"]}
```
