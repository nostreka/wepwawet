package store

// OperatorOperation is the closed, value-free index of durable work. Detail is
// always read through OperationViewByID; payloads and reported results never
// enter a browser list, even for operations whose cause is unknown.
type OperatorOperation struct {
	ID, Type, Status, CreatedAt, UpdatedAt                   string
	Target, Executor, Deployment, Unit, Installation, Source string
}

type OperatorOperationFilter struct {
	ID, Deployment, Unit, Installation, Target, Executor, Status string
	Limit, Offset                                                int
}

func (s *Store) OperatorOperations(filter OperatorOperationFilter) ([]OperatorOperation, error) {
	query := `SELECT id, type, status, created_at, updated_at, target, executor, deployment, unit, installation, source FROM (
		SELECT o.id, o.type, o.status, o.created_at, o.updated_at, o.target_id AS target, o.executor_id AS executor,
		COALESCE((SELECT deployment FROM steps WHERE operation_id=o.id AND deployment IS NOT NULL LIMIT 1),'') AS deployment,
		COALESCE((SELECT unit FROM steps WHERE operation_id=o.id AND unit IS NOT NULL LIMIT 1),'') AS unit,
		COALESCE((SELECT installation FROM steps WHERE operation_id=o.id AND installation IS NOT NULL LIMIT 1),'') AS installation,
		COALESCE((SELECT source FROM steps WHERE operation_id=o.id AND source IS NOT NULL LIMIT 1),'') AS source
		FROM operations o
		UNION ALL
		SELECT id, 'platform.apply', status, created_at, updated_at, '', '', '', '', '', '' FROM platform_operations
	) WHERE 1=1`
	var args []any
	for _, field := range []struct{ column, value string }{
		{"id", filter.ID}, {"deployment", filter.Deployment}, {"unit", filter.Unit}, {"installation", filter.Installation},
		{"target", filter.Target}, {"executor", filter.Executor}, {"status", filter.Status},
	} {
		if field.value != "" {
			query += " AND " + field.column + " = ?"
			args = append(args, field.value)
		}
	}
	limit := filter.Limit
	if limit < 1 || limit > 100 {
		limit = 50
	}
	offset := max(0, filter.Offset)
	query += " ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?"
	args = append(args, limit, offset)
	rows, err := s.db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []OperatorOperation
	for rows.Next() {
		var op OperatorOperation
		if err := rows.Scan(&op.ID, &op.Type, &op.Status, &op.CreatedAt, &op.UpdatedAt,
			&op.Target, &op.Executor, &op.Deployment, &op.Unit, &op.Installation, &op.Source); err != nil {
			return nil, err
		}
		out = append(out, op)
	}
	return out, rows.Err()
}
