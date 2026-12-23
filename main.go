package main

import (
	log "github.com/sirupsen/logrus"
	"xrayq/cmd"
)

func main() {
	if err := cmd.Execute(); err != nil {
		log.Fatal(err)
	}
}
