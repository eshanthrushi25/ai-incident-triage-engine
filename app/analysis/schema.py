"""Print the JSON Schema of the /analyze response.

Regenerate the published copy after changing `app/analysis/models.py`:

    .venv/bin/python -m app.analysis.schema > schemas/incident-analysis.v1.json

`tests/test_analyze_api.py` fails if the two ever differ.
"""

import json

from app.analysis.models import IncidentAnalysis


def schema_text() -> str:
    """The schema as stable, pretty-printed JSON with a trailing newline."""
    return json.dumps(IncidentAnalysis.model_json_schema(), indent=2, sort_keys=True) + "\n"


if __name__ == "__main__":
    print(schema_text(), end="")
