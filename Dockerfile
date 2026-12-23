# The STS, the offline verifier and the demo, in one small image.
FROM python:3.13-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

# An unprivileged user: the server needs no capability and writes nothing.
RUN useradd --create-home --uid 10001 sts
WORKDIR /app

COPY pyproject.toml README.md ./
COPY sts ./sts
COPY verifier ./verifier
RUN pip install ".[demo]"

# Not installed as packages, only present: `python -m demo.live` runs from here.
COPY demo ./demo

# Mount points for the compose demo. A named volume takes its ownership from the
# directory it is first mounted on, so creating them here is what lets every
# container run unprivileged.
RUN mkdir /registry /keys && chown sts:sts /registry /keys

USER sts
EXPOSE 8000

# One worker, always: keys and stores live in process memory (docs/operating.md).
CMD ["python", "-m", "uvicorn", "sts.app:app", "--host", "0.0.0.0", "--port", "8000"]
