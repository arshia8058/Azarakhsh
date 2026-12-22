-- Backfill domain-topology inbounds that lack extra.mode/public_port
-- (legacy/manual creates, empty public_port from the form): they are
-- served behind panel-domain:443 via nginx path routes, so links
-- must carry 443, never the internal listen port, and nginx route
-- generation must include them. Direct allocated-port inbounds
-- (e.g. SS ws on 25235, no proxy/bridge markers) are untouched.
UPDATE inbounds SET extra_json = json_set(
    extra_json,
    '$.mode', 'domain',
    '$.public_port', 443,
    '$.public_host', CASE
        WHEN COALESCE(json_extract(extra_json, '$.public_host'), '') = ''
            THEN host
        ELSE json_extract(extra_json, '$.public_host') END,
    '$.tls_mode', 'proxy')
WHERE transport IN ('ws', 'xhttp', 'httpupgrade', 'grpc')
  AND path <> ''
  AND (
      json_extract(extra_json, '$.mode') = 'domain'
      OR json_extract(extra_json, '$.bridge') = 1
      OR json_extract(extra_json, '$.tls_mode') = 'proxy'
      OR json_extract(extra_json, '$.public_port') = 443
      OR (security = 'tls' AND port BETWEEN 11001 AND 11999
          AND host <> ''
          AND host NOT GLOB '*[0-9].[0-9]*')
  );
