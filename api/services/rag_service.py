import json
import logging

from urllib.request import Request, urlopen
from urllib.error import HTTPError, URLError

from api.core.config import RAG_WORKER_URL

logger = logging.getLogger(__name__)

import os

RAG_WORKER_URL = os.getenv(
    "RAG_WORKER_URL",
    "http://127.0.0.1:8001",
)


def generate_explanation(question, top_k=5, retrieval_query=None):
    payload = {
        "question": question,
        "top_k": top_k,
        "retrieval_query": retrieval_query,
    }

    request = Request(
        f"{RAG_WORKER_URL}/explain",
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )

    try:
        with urlopen(request, timeout=310) as response:
            return json.loads(response.read().decode("utf-8"))

    except HTTPError as error:
        logger.error("RAG worker returned HTTP %s.", error.code)
        raise RuntimeError("RAG worker request failed.") from error

    except URLError as error:
        logger.error("RAG worker connection failed.")
        raise RuntimeError("Cannot connect to RAG worker.") from error

    except TimeoutError as error:
        logger.error("RAG worker request timed out.")
        raise RuntimeError("RAG worker request timed out.") from error

    except (json.JSONDecodeError, UnicodeDecodeError) as error:
        logger.exception("RAG worker returned an invalid response.")
        raise RuntimeError("RAG worker returned an invalid response.") from error