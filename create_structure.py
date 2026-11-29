import os

# Create project directories
dirs = [
    'analyzer/parser',
    'analyzer/headers',
    'analyzer/urls',
    'analyzer/content',
    'analyzer/attachments',
    'analyzer/correlation',
    'analyzer/scoring',
    'data/brands',
    'data/keywords_en',
    'data/keywords_hi',
    'data/risky_tlds',
    'data/risky_extensions',
    'data/allowlist',
    'data/shorteners',
    'tests/samples',
    'tests/static/css',
    'tests/static/js',
    'tests/static/html',
    'templates',
    'static/css',
    'static/js',
]

for d in dirs:
    os.makedirs(d, exist_ok=True)
    print(f'Created: {d}')

print('Directory structure created successfully')