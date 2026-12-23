import os
import re
import secrets
import time
from threading import BoundedSemaphore, Lock
from typing import Annotated

from threatcortex import deployment

from fastapi import APIRouter, Depends, FastAPI, HTTPException, Path, Query, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from fastapi.routing import APIRoute
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import URL, create_engine
from sqlalchemy.pool import NullPool

from . import models, queries

app = FastAPI(title="ThreatCortex AI", version="1.0", docs_url=None, redoc_url=None,
              swagger_ui_oauth2_redirect_url=None)


class ReadBudget:
    """Process-wide budget for the single shared API identity. Never queue excess work."""

    def __init__(self):
        self.lock = Lock()
        self.tokens = 60
        self.updated = 0.0

    def admit(self):
        with self.lock:
            now = time.monotonic()
            self.tokens = min(60, self.tokens + (now - self.updated) * 5)
            self.updated = now
            if self.tokens < 1:
                return False
            self.tokens -= 1
            return True


budget = ReadBudget()
read_slots = BoundedSemaphore(8)


@app.get("/health")
async def health() -> dict[str, str]:
    return {"status": "ok"}


@app.exception_handler(RequestValidationError)
async def invalid(request, exc):
    return JSONResponse({"detail": "Invalid request"}, status_code=422)


async def authorize(request: Request, credentials: Annotated[
    HTTPAuthorizationCredentials | None, Depends(HTTPBearer(auto_error=False))
]):
    token = (deployment.credential("bearer") if deployment.service()
             else os.getenv("API_BEARER_TOKEN", ""))
    if not re.fullmatch(r"[A-Za-z0-9._~-]{32,256}", token) or token == os.getenv("AI_API_KEY"):
        raise HTTPException(503, "Service unavailable")
    if (not credentials or len(request.headers.getlist("authorization")) != 1
            or not secrets.compare_digest(token.encode(), credentials.credentials.encode())):
        raise HTTPException(401, "Unauthorized", headers={"WWW-Authenticate": "Bearer"})
    if not budget.admit():
        raise HTTPException(429, "Too many requests", headers={"Retry-After": "1"})
    params = request.query_params
    numbers = [params[key] for key in ("limit", "offset") if key in params]
    if "id" in request.path_params:
        numbers.append(request.path_params["id"])
    if (len(params) != len(params.multi_items())
            or any(not re.fullmatch(r"[0-9]{1,19}", value) for value in numbers)):
        raise HTTPException(422, "Invalid request")


class ReadRoute(APIRoute):
    def get_route_handler(self):
        handler = super().get_route_handler()

        async def bounded(request):
            if len(request.scope["query_string"]) > 2048:
                raise HTTPException(414, "Query too long")
            if request.headers.get("content-length", "0") != "0" or "transfer-encoding" in request.headers:
                raise HTTPException(413, "Request bodies are unsupported")
            try:
                response = await handler(request)
                if len(response.body) <= 1024 * 1024:
                    response.headers["Cache-Control"] = "no-store"
                    return response
            except (HTTPException, RequestValidationError):
                raise
            except Exception:
                # Database and serialization errors can contain query parameters or raw data.
                pass
            return JSONResponse({"detail": "Service unavailable"}, status_code=503)

        return bounded


def reader_engine():
    internal = deployment.service() == "api"
    password = deployment.credential("api_db") if internal else os.environ["API_DB_PASSWORD"]
    database = os.environ["POSTGRES_DB"]
    port = int(os.environ["DB_PORT"])
    if not password or not database or not 1 <= port <= 65535:
        raise ValueError
    url = URL.create("postgresql+psycopg", username="tc_api", password=password,
                     host="db" if internal else "127.0.0.1", port=port, database=database)
    return create_engine(url, poolclass=NullPool, hide_parameters=True,
                         isolation_level="REPEATABLE READ", connect_args={
                             "connect_timeout": 3,
                             "options": "-c timezone=UTC -c search_path=intelligence "
                                        "-c statement_timeout=2000 -c lock_timeout=500 "
                                        "-c transaction_timeout=5000 -c default_transaction_read_only=on",
                         })


def read(operation, *args):
    if not read_slots.acquire(blocking=False):
        raise HTTPException(503, "Service unavailable", headers={"Retry-After": "1"})
    try:
        with reader_engine().begin() as conn:
            conn.exec_driver_sql("SET TRANSACTION READ ONLY")
            return operation(conn, *args)
    finally:
        read_slots.release()


api = APIRouter(prefix="/api/v1", dependencies=[Depends(authorize)], route_class=ReadRoute,
                responses={422: {"description": "Invalid request"},
                           413: {"description": "Request bodies are unsupported"},
                           429: {"description": "Too many requests"},
                           414: {"description": "Query too long"},
                           401: {"description": "Bearer token required"},
                           503: {"description": "Service unavailable"}})
Pagination = Annotated[models.Pagination, Query()]


@api.get("/intelligence")
def intelligence(filters: Annotated[models.Filters, Query()]) -> models.Page[models.Article]:
    """Search title and description literally. Publication dates are inclusive UTC days."""
    return read(queries.articles, filters)


@api.get("/intelligence/{id}", responses={404: {"description": "Unknown intelligence ID"}})
def detail(id: Annotated[int, Path(ge=1, le=2**63 - 1)],
           params: Annotated[models.Empty, Query()]) -> models.Report:
    """Return attribution, correlated CVEs and a validated draft matching current evidence."""
    result = read(queries.report, id)
    if result is None:
        raise HTTPException(404, "Report not found")
    return result


@api.get("/vulnerabilities")
def vulnerabilities(
    params: Annotated[models.VulnerabilityFilters, Query()],
) -> models.Page[models.Vulnerability]:
    """Filter by exact CVE. Sort by ID or descending observation, NVD retrieval, CVSS or KEV date."""
    return read(queries.vulnerabilities, params)


@api.get("/kev")
def kev(params: Pagination) -> models.Page[models.Kev]:
    """List stored KEV entries by newest addition and then CVE ID."""
    return read(queries.page, queries.KEV, params)


@api.get("/sources")
def sources(params: Pagination) -> models.Page[models.Source]:
    """Count attributed items by observed source ID."""
    return read(queries.page, queries.SOURCES, params)


@api.get("/statistics")
def statistics(params: Annotated[models.Empty, Query()]) -> models.Statistics:
    """Count stored intelligence and current enterprise assessments."""
    return read(queries.statistics)


app.include_router(api)
