FROM python:3.11-slim

WORKDIR /app

COPY pyproject.toml README.md LICENSE ./
COPY src ./src
COPY examples ./examples

RUN python -m pip install --no-cache-dir .

EXPOSE 8787

CMD ["agentsec", "firewall", "serve", "--policy", "examples/mcp_firewall/policy.yaml", "--host", "0.0.0.0", "--port", "8787"]
