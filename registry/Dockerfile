FROM python:3.12-slim
WORKDIR /srv
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY --chown=1000:1000 kanaloa/ /srv/kanaloa/
COPY --chown=1000:1000 schema/ /srv/schema/
RUN mkdir -p /data && chown 1000:1000 /data
USER 1000:1000
CMD ["python", "-m", "kanaloa"]
