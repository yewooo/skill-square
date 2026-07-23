from __future__ import annotations

import unittest
from unittest.mock import MagicMock, patch

from backend.catalog import search_skills


class CatalogSearchTests(unittest.TestCase):
    @patch("backend.catalog.connection")
    def test_recommended_sort_combines_downloads_and_freshness(self, mocked_connection: MagicMock) -> None:
        connection = MagicMock()
        count_cursor = MagicMock()
        count_cursor.fetchone.return_value = {"count": 0}
        rows_cursor = MagicMock()
        rows_cursor.fetchall.return_value = []
        facets_cursor = MagicMock()
        facets_cursor.fetchone.return_value = {
            "categories": [], "licenses": [], "skill_types": [], "runtime_policies": [],
            "source_types": [], "security_signals": {"scripted": 0, "network": 0, "secrets": 0},
        }
        connection.execute.side_effect = [count_cursor, rows_cursor, facets_cursor]
        context = MagicMock()
        context.__enter__.return_value = connection
        context.__exit__.return_value = False
        mocked_connection.return_value = context

        result = search_skills(
            q=None,
            category=None,
            license=None,
            skill_type=None,
            publisher=None,
            runtime_policy=None,
            source_type=None,
            has_scripts=None,
            requires_network=None,
            requires_secrets=None,
            page=1,
            page_size=20,
            sort="recommended",
        )

        self.assertEqual(result["sort"], "recommended")
        query, parameters = connection.execute.call_args_list[1].args
        self.assertIn("ln(v.download_count + 1) * 2", query)
        self.assertIn("now() - v.published_at", query)
        self.assertEqual(parameters, [20, 0])
        self.assertEqual(result["facets"]["security_signals"]["scripted"], 0)

    @patch("backend.catalog.connection")
    def test_catalog_filters_and_keyword_relevance_are_server_side(self, mocked_connection: MagicMock) -> None:
        connection = MagicMock()
        count_cursor = MagicMock()
        count_cursor.fetchone.return_value = {"count": 0}
        rows_cursor = MagicMock()
        rows_cursor.fetchall.return_value = []
        facets_cursor = MagicMock()
        facets_cursor.fetchone.return_value = {
            "categories": [], "licenses": [], "skill_types": [], "runtime_policies": [],
            "source_types": [], "security_signals": {"scripted": 0, "network": 0, "secrets": 0},
        }
        connection.execute.side_effect = [count_cursor, rows_cursor, facets_cursor]
        context = MagicMock()
        context.__enter__.return_value = connection
        context.__exit__.return_value = False
        mocked_connection.return_value = context

        result = search_skills(
            q="文档",
            category="效率工具",
            license="MIT",
            skill_type="instruction_only",
            publisher=None,
            runtime_policy="instruction_only_allowed",
            source_type="repository",
            has_scripts=False,
            requires_network=False,
            requires_secrets=False,
            page=1,
            page_size=20,
            sort="recommended",
        )

        count_query, count_parameters = connection.execute.call_args_list[0].args
        rows_query, rows_parameters = connection.execute.call_args_list[1].args
        self.assertIn("s.category = %s", count_query)
        self.assertIn("v.runtime_policy = %s", count_query)
        self.assertIn("contains_scripts", count_query)
        self.assertIn("direct_network_egress", count_query)
        self.assertIn("secret_names", count_query)
        self.assertIn("char_length(s.display_name) asc", rows_query)
        self.assertIn("when lower(s.slug) = lower(%s)", rows_query)
        self.assertEqual(count_parameters[-6:], ["MIT", "instruction_only", "instruction_only_allowed", "repository", False, False, False][-6:])
        self.assertEqual(rows_parameters[-2:], [20, 0])
        self.assertEqual(result["filters"]["q"], "文档")


if __name__ == "__main__":
    unittest.main()
