"""Initialize derived constraints and verify read access to canonical report lineage."""

import psycopg

from rlredteam.storage.neo4j_projection import Neo4jProjectionStore
from rlredteam.storage.postgres_logger import connection_string


def main():
    with psycopg.connect(connection_string()) as connection:
        connection.execute("SELECT 1 FROM analytical_report_lineage LIMIT 1")
    graph = Neo4jProjectionStore.connect()
    try:
        graph.ensure_constraints()
    finally:
        graph.close()


if __name__ == "__main__":
    main()
