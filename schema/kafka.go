package schema

// KafkaHeaderNames is the exact canonical-event application header allow-list.
// Broker metadata is intentionally not represented here.
var kafkaHeaderNames = [...]KafkaHeaderName{
	KafkaHeaderContentType,
	KafkaHeaderSchemaID,
	KafkaHeaderSchemaVersion,
	KafkaHeaderTraceID,
	KafkaHeaderTenantID,
	KafkaHeaderProducer,
}

func CanonicalKafkaHeaderNames() [6]KafkaHeaderName { return kafkaHeaderNames }
