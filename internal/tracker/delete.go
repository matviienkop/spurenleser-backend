package tracker

import (
	"go.mongodb.org/mongo-driver/v2/bson"
	"net/http"
)

func (a *API) deleteDevice(w http.ResponseWriter, r *http.Request) {
	user := a.user(w, r)
	if user == "" {
		return
	}
	device := r.PathValue("device")
	// This write serializes with the device write inside every ingestion transaction.
	// Keep the revoked device until cleanup succeeds so the owner can retry safely.
	result, err := a.store.DB.Collection("devices").UpdateOne(r.Context(), bson.M{"_id": device, "owner_id": user}, bson.M{"$set": bson.M{"deleting": true}, "$inc": bson.M{"write_revision": 1}})
	if err != nil {
		failed(w, "revoke_device", err)
		return
	}
	if result.MatchedCount == 0 {
		problem(w, 404, "device_not_found")
		return
	}
	for _, collection := range []string{"events", "device_challenges"} {
		if _, err = a.store.DB.Collection(collection).DeleteMany(r.Context(), bson.M{"device": device}); err != nil {
			failed(w, "purge_device", err)
			return
		}
	}
	if _, err = a.store.DB.Collection("devices").DeleteOne(r.Context(), bson.M{"_id": device, "owner_id": user, "deleting": true}); err != nil {
		failed(w, "delete_device", err)
		return
	}
	w.WriteHeader(204)
}
