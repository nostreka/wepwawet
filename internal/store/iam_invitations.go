package store

import "database/sql"

// BeginIAMInvitation claims a send before the provider call. An unanswered call
// remains pending and cannot silently produce another email on a retry.
func (s *Store) BeginIAMInvitation(issuer, userID string) (bool, string, error) {
	result, err := s.db.Exec(`INSERT INTO iam_invitations(issuer,user_id,requested_at) VALUES(?,?,?) ON CONFLICT DO NOTHING`, issuer, userID, now())
	if err != nil {
		return false, "", err
	}
	count, err := result.RowsAffected()
	if err != nil {
		return false, "", err
	}
	state, err := s.IAMInvitationState(issuer, userID)
	return count == 1, state, err
}
func (s *Store) IAMInvitationState(issuer, userID string) (string, error) {
	var sent string
	err := s.db.QueryRow(`SELECT sent_at FROM iam_invitations WHERE issuer=? AND user_id=?`, issuer, userID).Scan(&sent)
	if err == sql.ErrNoRows {
		return "not-requested", nil
	}
	if err != nil {
		return "", err
	}
	if sent == "" {
		return "pending", nil
	}
	return "sent", nil
}
func (s *Store) CompleteIAMInvitation(issuer, userID string) error {
	_, err := s.db.Exec(`UPDATE iam_invitations SET sent_at=? WHERE issuer=? AND user_id=?`, now(), issuer, userID)
	return err
}
