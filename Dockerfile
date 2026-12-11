FROM python:3.12-slim

# git is OPTIONAL: it only enables the commit-history check. If the network blocks apt
# (VPN / DNS / proxy), the build still succeeds and the scanner skips that one check.
RUN echo 'Acquire::Retries "5";' > /etc/apt/apt.conf.d/80retries \
    && ( apt-get update \
         && apt-get install -y --no-install-recommends git \
         && rm -rf /var/lib/apt/lists/* \
         && git config --system --add safe.directory '*' \
       ) || echo "WARNING: git not installed - commit-history check disabled"

RUN useradd -m guard
WORKDIR /app
COPY cortexflow ./cortexflow
COPY demo ./demo
COPY tests ./tests
COPY certs ./certs

# reports / audit log land here (mount a folder to keep them)
WORKDIR /out
RUN chown guard /out
USER guard
ENV PYTHONPATH=/app PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1

EXPOSE 8080
ENTRYPOINT ["python", "-m", "cortexflow"]
# default = web dashboard, so `docker run -p 8080:8080 cortexflow` just works
CMD ["serve", "--host", "0.0.0.0", "--port", "8080"]
