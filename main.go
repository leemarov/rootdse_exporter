package main

import (
	"net/http"
	"os"
	"time"
	"log"
	"fmt"
	"crypto/tls"

	"github.com/prometheus/client_golang/prometheus"
	// "github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	// "github.com/prometheus/client_golang/prometheus/promauto"
	"github.com/go-ldap/ldap/v3"
)

type rootDSEMetrics struct {
	rootDSESuccess *prometheus.GaugeVec
	rootDSEDuration *prometheus.HistogramVec
}


type RootDSEError struct {
	Hostname string
	Err error
}

func (e *RootDSEError) Error() string {
	return fmt.Sprintf("Host %s failed to get rootDSE: %s", e.Hostname, e.Err)
}

func ldap_connect(protocol string, fqdn string, port string, metrics *rootDSEMetrics) error {

	start := time.Now()
	success := false
	
	defer func() {
		duration := time.Since(start).Seconds()
		metrics.rootDSEDuration.WithLabelValues(fqdn, port).Observe(duration)
		if success {
			metrics.rootDSESuccess.WithLabelValues(fqdn, port).Set(1)
		} else {
			metrics.rootDSESuccess.WithLabelValues(fqdn, port).Set(0)
		}
	}()

	var conn *ldap.Conn
	var err error
	conString := fmt.Sprintf("%s://%s:%s", protocol,fqdn,port)
	if port == "636" || port == "3269" {
		conn, err = ldap.DialURL(conString)
	} else {
		conn, err = ldap.DialURL(conString, ldap.DialWithTLSConfig(
			&tls.Config{
				InsecureSkipVerify: true,
			},
			))
	}
	if err != nil {
		return &RootDSEError{
			Hostname: conString,
			Err: fmt.Errorf("Connection failed"),
		}
	}
	defer conn.Close()

	err = conn.UnauthenticatedBind("")
	if err != nil {
		return &RootDSEError{
			Hostname: conString,
			Err: fmt.Errorf("Bind failed"),
		}
	}

	// search rootDSE

	searchRequest := ldap.NewSearchRequest(
		"",
		ldap.ScopeBaseObject,
		ldap.NeverDerefAliases,
		0,
		0,
		false,
		"(objectClass=*)",
		[]string{
			"defaultNamingContext",
			"dnsHostName",
			"ldapServiceName",
			"serverName",
			"currentTime",
			"namingContexts",
		},
		nil,
		)

	result, err := conn.Search(searchRequest)
	if err != nil {
		return &RootDSEError{
			Hostname: conString,
			Err: fmt.Errorf("Search failed"),
		}
	}
	result.Print()

	if len(result.Entries) == 0 {
		return &RootDSEError{
			Hostname: conString,
			Err: fmt.Errorf("No rootDSE entry returned"),
		}
	}

	// entry := result.Entries[0]
	// for _, attr := range entry.Attributes {
	// 	for _, val := range attr.Values {
	// 		log.Printf("%-40s %s\n", attr.Name+":", val)
	// 	}
	// }

	success = true
	return nil
}

func scanLdap(fqdn string, registry *prometheus.Registry) error {

	m := &rootDSEMetrics{
		rootDSESuccess: prometheus.NewGaugeVec(
			prometheus.GaugeOpts{
				Name: "ldap_rootdse_success",
				Help: "Whether the last rootDSE lookup succeeded (1 = success, 0 = failure)",
			},
			[]string{"hostname","port"},
		),
		rootDSEDuration: prometheus.NewHistogramVec(
			prometheus.HistogramOpts{
				Name: "ldap_rootdse_lookup_duration",
				Help: "Duration of the rootDSE lookup in seconds",
				Buckets: prometheus.DefBuckets,
			},
			[]string{"hostname","port"},
		),
	}
	
	registry.MustRegister(m.rootDSEDuration, m.rootDSESuccess)

	err := ldap_connect("ldap", fqdn, "389", m) 
	if err != nil {
		log.Println(err)
	} else {log.Printf("%s:%s success", fqdn, "389")}
	err = ldap_connect("ldaps", fqdn, "636", m)
	if err != nil {
		log.Println(err)
	} else {log.Printf("%s:%s success", fqdn, "636")}
	err = ldap_connect("ldap", fqdn, "3268", m)
	if err != nil {
		log.Println(err)
	} else {log.Printf("%s:%s success", fqdn, "3268")}
	err = ldap_connect("ldaps", fqdn, "3269", m)
	if err != nil {
		log.Println(err)
	} else {log.Printf("%s:%s success", fqdn, "3269")}
	return nil
}

func metricsHandler(w http.ResponseWriter, r *http.Request) {
	target := r.URL.Query().Get("target")
	if target == "" {
		http.Error(w, "missing 'target' query param", http.StatusBadRequest)
		return
	}

	//fresh reg per scrape
	registry := prometheus.NewRegistry()

	if err := scanLdap(target, registry); err != nil {
		log.Printf("rootDSE query failed for %s: %v", target, err)
	}

	promhttp.HandlerFor(registry, promhttp.HandlerOpts{}).ServeHTTP(w, r)

}

func main() {
	os.Exit(run())
}

func run() int {
	http.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	http.HandleFunc("/metrics",metricsHandler)

	port := "9330"
	log.Printf("Listening on port %s", port)
	http.ListenAndServe(fmt.Sprintf(":%s", port), nil)

	return 0
}
