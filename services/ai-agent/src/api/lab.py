from fastapi import FastAPI
app = FastAPI(title="OA Agent lab", docs_url=None, redoc_url=None, openapi_url=None)
@app.get("/lab/health")
def health():
    return {"status": "ok", "mode": "stage02c-synthetic", "component": "agent", "external_model": False, "formal_execution": False}
