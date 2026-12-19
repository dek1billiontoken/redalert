// Package events defines the observable events emitted by the agent runtime.
package events

// Event is a single observable step of an agent run.
//
// Kinds:
//
//	status      - run state change (data: state, detail)
//	text        - assistant text chunk or complete message (data: final, agent)
//	reasoning   - model reasoning/thinking text (optional)
//	tool_call   - a tool is about to run (data: call_id, name, args, agent)
//	tool_result - a tool finished (data: call_id, name, ok, summary, elapsed, agent)
//	finding     - a finding was recorded (data: finding map)
//	usage       - token usage delta (data: prompt_tokens, completion_tokens, total_tokens)
//	error       - an error occurred (data: message, agent)
//	done        - a turn finished (data: agent)
//	cancelled   - the turn was cancelled
type Event struct {
	Kind string         `json:"kind"`
	Text string         `json:"text"`
	Data map[string]any `json:"data"`
}

// Emit is a callback receiving events.
type Emit func(Event)

// New creates an Event with an initialized data map.
func New(kind, text string, data map[string]any) Event {
	if data == nil {
		data = map[string]any{}
	}
	return Event{Kind: kind, Text: text, Data: data}
}
