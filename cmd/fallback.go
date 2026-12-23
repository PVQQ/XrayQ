package cmd

import (
	"errors"
	"fmt"
	"reflect"
	"strconv"

	"xrayq/service/controller"
	"github.com/go-viper/mapstructure/v2"
)

// Viper would silently coerce false, "" or 0.5 to zero, disabling the limit.
// Keep the normal conversions for all existing configuration fields.
func decodeFallbackLimit(c *mapstructure.DecoderConfig) {
	c.DecodeHook = mapstructure.ComposeDecodeHookFunc(c.DecodeHook,
		func(_, to reflect.Type, value any) (any, error) {
			if to != reflect.TypeFor[controller.FallbackKbps]() {
				return value, nil
			}
			n, err := strconv.ParseInt(fmt.Sprint(value), 10, 64)
			if err != nil {
				return nil, errors.New("expected integer Kbps")
			}
			return n, nil
		})
}
