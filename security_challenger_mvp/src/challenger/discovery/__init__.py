"""Discovery package: aggressive attack-surface mapping.

Native reimplementation of crawler-class capabilities (form extraction, URL-shape
dedup, JS endpoint mining, known-files mining, near-duplicate filtering) running
entirely inside the project's pinned transport and scope gates.
"""

from challenger.discovery.attack import AttackSurface
from challenger.discovery.forms import FormExtractor, FormInfo, InputField
from challenger.discovery.jsminer import extract_js_endpoints
from challenger.discovery.knownfiles import RobotsResult, parse_robots_txt, parse_sitemap_xml
from challenger.discovery.params import extract_query_params, param_bearing_url
from challenger.discovery.simhash import SimilarityFilter, hamming_distance, simhash64
from challenger.discovery.urlshape import URLShapeNormalizer, url_shape

__all__ = [
    "AttackSurface",
    "FormExtractor",
    "FormInfo",
    "InputField",
    "RobotsResult",
    "SimilarityFilter",
    "URLShapeNormalizer",
    "extract_js_endpoints",
    "extract_query_params",
    "hamming_distance",
    "param_bearing_url",
    "parse_robots_txt",
    "parse_sitemap_xml",
    "simhash64",
    "url_shape",
]
