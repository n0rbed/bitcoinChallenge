import os
import sys
import json
import subprocess
import tempfile
import shutil
import uvicorn

from fastapi import FastAPI, Request, HTTPException, UploadFile, File, Form
from fastapi.responses import JSONResponse, FileResponse
from fastapi.middleware.cors import CORSMiddleware
from typing import Optional

app = FastAPI()

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

PORT = 3000
OUT_DIR = "out"

if not os.path.exists(OUT_DIR):
    os.makedirs(OUT_DIR)


# ---------------------------------------------------------------------------
# Helper: run cli.sh and collect output JSON files
# ---------------------------------------------------------------------------

def _run_cli_and_collect(blk_path: str, rev_path: str, xor_path: Optional[str]) -> list:
    """
    Invoke cli.sh with the given file paths, then read every *.json written
    to OUT_DIR and return them as a list of dicts.

    Raises RuntimeError with stderr on non-zero exit so callers can surface
    a meaningful message.
    """
    # Wipe old output so we never mix results from different runs
    for fname in os.listdir(OUT_DIR):
        if fname.endswith(".json"):
            os.remove(os.path.join(OUT_DIR, fname))

    cmd = ["./cli.sh", "--block", blk_path, rev_path]
    if xor_path:
        cmd.append(xor_path)

    result = subprocess.run(
        cmd,
        capture_output=True,
        text=True,
    )

    if result.returncode != 0:
        raise RuntimeError(
            f"cli.sh exited with code {result.returncode}.\n"
            f"STDOUT: {result.stdout}\n"
            f"STDERR: {result.stderr}"
        )

    blocks = []
    for fname in sorted(os.listdir(OUT_DIR)):
        if fname.endswith(".json"):
            with open(os.path.join(OUT_DIR, fname), "r") as fh:
                blocks.append(json.load(fh))

    return blocks


# ---------------------------------------------------------------------------
# Health check
# ---------------------------------------------------------------------------

@app.get("/api/health")
async def health():
    return {"ok": True}


# ---------------------------------------------------------------------------
# Transaction parsing  (JSON body, unchanged from original intent)
# ---------------------------------------------------------------------------

@app.post("/api/parse_tx")
async def parse_tx(request: Request):
    """
    Accept a raw JSON fixture (raw_tx + prevouts) and invoke the CLI in
    tx-parse mode.  The CLI is expected to write a single JSON file to OUT_DIR.
    """
    try:
        body = await request.body()
        payload = json.loads(body)
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Invalid JSON body: {exc}")

    # Write the fixture to a temp file so the CLI can consume it
    with tempfile.NamedTemporaryFile(
        mode="w", suffix=".json", delete=False
    ) as tmp:
        json.dump(payload, tmp)
        fixture_path = tmp.name

    try:
        # Wipe old output
        for fname in os.listdir(OUT_DIR):
            if fname.endswith(".json"):
                os.remove(os.path.join(OUT_DIR, fname))

        result = subprocess.run(
            ["./cli.sh", fixture_path],
            capture_output=True,
            text=True,
        )

        if result.returncode != 0:
            return JSONResponse(
                status_code=500,
                content={
                    "error": "CLI error",
                    "details": result.stderr or result.stdout,
                },
            )

        # Collect the single output file
        for fname in sorted(os.listdir(OUT_DIR)):
            if fname.endswith(".json"):
                with open(os.path.join(OUT_DIR, fname)) as fh:
                    return JSONResponse(json.load(fh))

        # Fallback: if the CLI printed JSON to stdout, use that
        if result.stdout.strip():
            try:
                return JSONResponse(json.loads(result.stdout))
            except json.JSONDecodeError:
                pass

        return JSONResponse(
            status_code=500,
            content={
                "error": "No output produced",
                "details": "cli.sh ran successfully but wrote no JSON files.",
            },
        )
    finally:
        os.unlink(fixture_path)


# ---------------------------------------------------------------------------
# Block analysis  (multipart/form-data — THIS IS THE FIX)
# ---------------------------------------------------------------------------

@app.post("/api/analyze")
async def analyze(
    blk: UploadFile = File(..., description="blk*.dat file"),
    rev: UploadFile = File(..., description="rev*.dat file"),
    xor: Optional[UploadFile] = File(None, description="xor.dat file (optional)"),
):
    """
    Accept blk*.dat, rev*.dat, and optionally xor.dat as multipart file
    uploads, persist them to a temporary directory, invoke cli.sh, and return
    the parsed block data.

    The original backend used a Pydantic JSON model here, which is why it
    never received the files the browser was actually sending.
    """
    tmp_dir = tempfile.mkdtemp(prefix="chainlens_")
    try:
        # --- Save uploaded files to disk ---
        blk_path = os.path.join(tmp_dir, blk.filename or "blk.dat")
        rev_path = os.path.join(tmp_dir, rev.filename or "rev.dat")

        with open(blk_path, "wb") as fh:
            shutil.copyfileobj(blk.file, fh)

        with open(rev_path, "wb") as fh:
            shutil.copyfileobj(rev.file, fh)

        xor_path = None
        if xor is not None:
            xor_path = os.path.join(tmp_dir, xor.filename or "xor.dat")
            with open(xor_path, "wb") as fh:
                shutil.copyfileobj(xor.file, fh)

        # --- Run the CLI ---
        try:
            blocks = _run_cli_and_collect(blk_path, rev_path, xor_path)
        except RuntimeError as exc:
            return JSONResponse(
                status_code=500,
                content={"error": "CLI error", "details": str(exc)},
            )

        if not blocks:
            return JSONResponse(
                status_code=500,
                content={
                    "error": "No blocks found",
                    "details": (
                        "cli.sh ran successfully but produced no JSON output. "
                        "Check that OUT_DIR is correct and cli.sh writes to it."
                    ),
                },
            )

        return {"blocks": blocks}

    finally:
        # Always clean up the temp directory
        shutil.rmtree(tmp_dir, ignore_errors=True)


# ---------------------------------------------------------------------------
# Static file serving
# ---------------------------------------------------------------------------

@app.get("/")
async def serve_index():
    return FileResponse("index.html")


@app.get("/{file_path:path}")
async def serve_static(file_path: str):
    full_path = os.path.join(".", file_path)
    if os.path.isfile(full_path):
        return FileResponse(full_path)
    raise HTTPException(status_code=404, detail=f"Not found: {file_path}")


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    uvicorn.run(app, host="0.0.0.0", port=PORT, reload=False)