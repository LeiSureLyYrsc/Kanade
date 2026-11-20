from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

from kanade.api import auth, events, pairing, sessions


app = FastAPI(title="Kanade control plane", version="0.1.0")
for module in (auth, pairing, sessions, events):
    app.include_router(module.router, prefix="/v1")


@app.exception_handler(RequestValidationError)
async def invalid_input(_: Request, exc: RequestValidationError) -> JSONResponse:
    # FastAPI validation errors may contain the original password/token or whole body.
    return JSONResponse(status_code=422, content={"detail": {"code": "invalid_input"}})


@app.middleware("http")
async def private_responses(request: Request, call_next):
    response = await call_next(request)
    response.headers["Cache-Control"] = "no-store"
    return response
