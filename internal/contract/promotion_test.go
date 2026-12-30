package contract_test

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/nostreka/wepwawet/internal/contract"
)

const promotionZero = "0000000000000000000000000000000000000000000000000000000000000000"

// unitPromotionDoc runs one app and its worker in two units with their own
// images. Both images start from the same bytes under different packages.
func unitPromotionDoc() string {
	return `x-wepwawet:
  version: 1
  deployment: proof
  releases:
    production:
      source_repository: nostreka/proof
      promotion: manual
      artifacts:
        production:
          service: app
          unit: production
          input: APP_IMAGE
  units:
    development:
      target: alder
      compose_env:
        APP_IMAGE: git.example.com/nostreka/proof/image@sha256:` + promotionZero + `
    production:
      target: alder
      compose_env:
        APP_IMAGE: git.example.com/nostreka/proof/production@sha256:` + promotionZero + ` # kept
services:
  app:
    image: ${APP_IMAGE}
  worker:
    image: ${APP_IMAGE}
`
}

// Catches: a promotion for one unit moving another one whose image starts from
// the same digest, or rewriting more of the document than the one value.
func TestUnitPromotionLeavesEveryOtherRenderAlone(t *testing.T) {
	ctx := context.Background()
	document := []byte(unitPromotionDoc())
	before, err := contract.Validate(ctx, document, "proof")
	if err != nil {
		t.Fatal(err)
	}
	if pins := before.Result.Artifacts; len(pins) != 1 || pins[0].Unit != "production" || pins[0].Service != "app" {
		t.Fatalf("pins = %+v", pins)
	}
	image := "git.example.com/nostreka/proof/production@sha256:" + strings.Repeat("2", 64)
	promoted, err := before.Promote(ctx, document, []contract.ImagePromotion{
		{Service: "app", Unit: "production", Input: "APP_IMAGE", Image: image}})
	if err != nil {
		t.Fatal(err)
	}
	if want := strings.Replace(unitPromotionDoc(), "git.example.com/nostreka/proof/production@sha256:"+promotionZero, image, 1); string(promoted) != want {
		t.Fatalf("promotion changed more than one value:\n%s", promoted)
	}
	after, err := contract.Validate(ctx, promoted, "proof")
	if err != nil {
		t.Fatal(err)
	}
	for unit, changes := range map[string]bool{"development": false, "production": true} {
		was, err := before.UnitActivationDigest(unit)
		if err != nil {
			t.Fatal(err)
		}
		is, err := after.UnitActivationDigest(unit)
		if err != nil {
			t.Fatal(err)
		}
		if (was != is) != changes {
			t.Errorf("unit %s changed = %t, want %t", unit, was != is, changes)
		}
	}
	project, err := after.Unit("production")
	if err != nil {
		t.Fatal(err)
	}
	for _, service := range []string{"app", "worker"} {
		if project.Services[service].Image != image {
			t.Errorf("production %s runs %s", service, project.Services[service].Image)
		}
	}
}

// Catches: a mapping accepted although its promotion could reach another unit,
// miss the service, or merge by itself before its origin can be verified.
func TestUnitPromotionRefusesWhatItCannotPromoteAlone(t *testing.T) {
	production := "APP_IMAGE: git.example.com/nostreka/proof/production@sha256:" + promotionZero
	development := "APP_IMAGE: git.example.com/nostreka/proof/image@sha256:" + promotionZero
	shared := "git.example.com/nostreka/proof/production@sha256:" + promotionZero
	for name, test := range map[string]struct {
		edit []string
		want string
	}{
		"unit without input":  {[]string{"          input: APP_IMAGE\n", ""}, "declare unit and input together"},
		"input without unit":  {[]string{"          unit: production\n", ""}, "declare unit and input together"},
		"unknown unit":        {[]string{"unit: production", "unit: staging"}, "not a declared unit"},
		"unknown input":       {[]string{"input: APP_IMAGE", "input: OTHER"}, "must hold the whole image"},
		"another package":     {[]string{production, development}, "image must follow"},
		"automatic promotion": {[]string{"promotion: manual", "promotion: automatic"}, "release_job is required"},
		"value anchored for another unit": {[]string{
			production, "APP_IMAGE: &image " + shared,
			// The anchor has to come first, so production moves ahead.
			"    development:\n      target: alder\n      compose_env:\n        " + development + "\n", "",
			"services:\n", "    zeta:\n      target: alder\n      compose_env:\n        APP_IMAGE: *image\nservices:\n",
		}, `also change unit "zeta"`},
		"value aliased from another unit": {[]string{
			development, "APP_IMAGE: &image " + shared, production, "APP_IMAGE: *image",
		}, "not through a YAML alias"},
		"whole compose_env aliased": {[]string{
			"compose_env:\n        " + development, "compose_env: &env\n        APP_IMAGE: " + shared,
			"compose_env:\n        " + production + " # kept", "compose_env: *env",
		}, "not through a YAML alias"},
		"value merged from another unit": {[]string{
			"compose_env:\n        " + development, "compose_env: &env\n        APP_IMAGE: " + shared,
			production + " # kept", "<<: *env",
		}, "not through a YAML alias"},
		"service with a literal image": {[]string{
			"  app:\n    image: ${APP_IMAGE}", "  app:\n    image: " + shared,
		}, "does not take its image from"},
		"group across units": {[]string{
			"      promotion: manual\n", "      promotion: manual\n      group: true\n",
			"          input: APP_IMAGE\n", "          input: APP_IMAGE\n        image:\n          service: app\n          unit: development\n          input: APP_IMAGE\n",
		}, "differs within the group"},
	} {
		t.Run(name, func(t *testing.T) {
			document := unitPromotionDoc()
			for i := 0; i < len(test.edit); i += 2 {
				if !strings.Contains(document, test.edit[i]) {
					t.Fatalf("fixture lacks %q", test.edit[i])
				}
				document = strings.Replace(document, test.edit[i], test.edit[i+1], 1)
			}
			if _, err := contract.Validate(context.Background(), []byte(document), "proof"); err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("error = %v, want %q\n%s", err, test.want, document)
			}
		})
	}
}

// Catches: a group of one unit promoting only a part of its images, or a
// second mapping for another unit getting in its way.
func TestUnitPromotionOfAGroup(t *testing.T) {
	ctx := context.Background()
	image := func(name, digit string) string {
		return fmt.Sprintf("git.example.com/nostreka/proof/%s@sha256:%s", name, strings.Repeat(digit, 64))
	}
	document := []byte(`x-wepwawet:
  version: 1
  deployment: proof
  releases:
    beta:
      source_repository: nostreka/proof
      promotion: manual
      artifacts:
        api-beta: {service: api, unit: beta, input: API_IMAGE}
    production:
      source_repository: nostreka/proof
      promotion: manual
      group: true
      artifacts:
        api: {service: api, unit: production, input: API_IMAGE}
        panel: {service: panel, unit: production, input: PANEL_IMAGE}
  units:
    beta:
      target: alder
      compose_env:
        API_IMAGE: ` + image("api-beta", "0") + `
        PANEL_IMAGE: ` + image("panel", "0") + `
    production:
      target: alder
      compose_env:
        API_IMAGE: ` + image("api", "0") + `
        PANEL_IMAGE: ` + image("panel", "0") + `
services:
  api:
    image: ${API_IMAGE}
  panel:
    image: ${PANEL_IMAGE}
`)
	valid, err := contract.Validate(ctx, document, "proof")
	if err != nil {
		t.Fatal(err)
	}
	promoted, err := valid.Promote(ctx, document, []contract.ImagePromotion{
		{Service: "api", Unit: "production", Input: "API_IMAGE", Image: image("api", "3")},
		{Service: "panel", Unit: "production", Input: "PANEL_IMAGE", Image: image("panel", "3")},
	})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(string(promoted), strings.Repeat("3", 64)) != 2 || strings.Count(string(promoted), promotionZero) != 2 {
		t.Fatalf("group promotion:\n%s", promoted)
	}
}
