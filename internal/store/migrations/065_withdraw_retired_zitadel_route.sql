DELETE FROM target_routes
WHERE target_id = 'alder'
  AND host = 'id.example.net'
  AND exposure = 'private'
  AND deployment = 'nostreka-zitadel'
  AND unit = '';
