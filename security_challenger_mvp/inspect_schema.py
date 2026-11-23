from challenger.config import ChecksConfig
import json
s = ChecksConfig.model_json_schema()
print(json.dumps(s['$defs']['XSSCheckConfig'], indent=2))
print('---')
print(json.dumps(s['$defs']['GraphQLIntrospectionConfig'], indent=2))
