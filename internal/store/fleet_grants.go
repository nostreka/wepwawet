package store

import (
	"github.com/nostreka/wepwawet/internal/contract"
)

type FleetWorkloadParticipant struct {
	Deployment string  `json:"deployment"`
	Unit       string  `json:"unit"`
	Service    *string `json:"service"`
	Target     string  `json:"target"`
}

type FleetGrantSide struct {
	Generation        int    `json:"generation"`
	AppliedGeneration int    `json:"applied_generation"`
	Health            string `json:"health"`
}

type FleetGrantListener struct {
	Transport string `json:"transport"`
	Address   string `json:"address"`
	Port      int    `json:"port"`
	Target    string `json:"target"`
}

// FleetWorkloadGrant deliberately projects individual value-free fields, not
// the grant record containing certificate and secret authority references.
type FleetWorkloadGrant struct {
	ID             string                   `json:"id"`
	ComposeProject string                   `json:"compose_project"`
	DesiredPresent bool                     `json:"desired_present"`
	Provider       FleetWorkloadParticipant `json:"provider"`
	Consumer       FleetWorkloadParticipant `json:"consumer"`
	Protocol       string                   `json:"protocol"`
	Locality       string                   `json:"locality"`
	Listener       *FleetGrantListener      `json:"listener"`
	ProviderPort   int                      `json:"provider_port"`
	Networks       FleetGrantNetworks       `json:"networks"`
	Ingress        FleetGrantSide           `json:"ingress"`
	Egress         FleetGrantSide           `json:"egress"`
}

type FleetGrantNetworks struct {
	Provider  string `json:"provider"`
	Consumer  string `json:"consumer"`
	Transport string `json:"transport"`
}

func (s *Store) fleetWorkloadGrants() ([]FleetWorkloadGrant, error) {
	rows, err := s.db.Query(`SELECT g.grant_id, g.desired_present,
	 pd.name,g.provider_unit,COALESCE(sd.endpoint,''),g.provider_target,
	 cd.name,g.consumer_unit,g.consumer_service,g.consumer_target,
	 g.protocol,g.locality,g.listener_target,g.listener_port,COALESCE(t.address,''),COALESCE(sd.port,0),
	 g.ingress_generation,g.ingress_applied_generation,g.ingress_health,
	 g.egress_generation,g.egress_applied_generation,g.egress_health
	 FROM service_workload_grants g
	 JOIN deployments pd ON pd.id=g.producer_deployment_id
	 JOIN deployments cd ON cd.id=g.consumer_deployment_id
	 LEFT JOIN secret_declarations sd ON sd.deployment_id=g.producer_deployment_id AND sd.secret_id=g.producer_secret_id
	 LEFT JOIN targets t ON t.id=g.listener_target
	 ORDER BY g.grant_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []FleetWorkloadGrant{}
	for rows.Next() {
		var grant FleetWorkloadGrant
		var endpoint, listenerTarget, address, consumerService string
		var port int
		if err := rows.Scan(&grant.ID, &grant.DesiredPresent,
			&grant.Provider.Deployment, &grant.Provider.Unit, &endpoint, &grant.Provider.Target,
			&grant.Consumer.Deployment, &grant.Consumer.Unit, &consumerService, &grant.Consumer.Target,
			&grant.Protocol, &grant.Locality, &listenerTarget, &port, &address, &grant.ProviderPort,
			&grant.Ingress.Generation, &grant.Ingress.AppliedGeneration, &grant.Ingress.Health,
			&grant.Egress.Generation, &grant.Egress.AppliedGeneration, &grant.Egress.Health); err != nil {
			return nil, err
		}
		if endpoint != "" {
			service, _, err := contract.ParseEndpointRef(endpoint)
			if err != nil {
				return nil, err
			}
			grant.Provider.Service = &service
		}
		grant.Consumer.Service = &consumerService
		grant.ComposeProject = contract.ServiceGrantProject(grant.ID)
		grant.Networks = FleetGrantNetworks{Provider: contract.ServiceGrantProviderNetwork(grant.ID), Consumer: contract.ServiceGrantConsumerNetwork(grant.ID), Transport: contract.ServiceGrantTransportNetwork(grant.ID)}
		// Target-local transport has no host publication; its container ingress
		// listener is observed by joining the project/network identities above.
		if listenerTarget != "" && port != 0 {
			grant.Listener = &FleetGrantListener{Transport: "tcp", Address: address, Port: port, Target: listenerTarget}
		}
		out = append(out, grant)
	}
	return out, rows.Err()
}
