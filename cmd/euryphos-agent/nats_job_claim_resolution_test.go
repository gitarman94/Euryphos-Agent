package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func validAgentNATSJobClaimResolutionFixture() agentNATSJobClaimResolutionRequest {
	return agentNATSJobClaimResolutionRequest{
		ProtocolVersion:agentNATSWorkMessageVersion, Type:agentNATSJobClaimResolutionRequestType,
		MessageID:"11111111-1111-4111-8111-111111111111",
		DeviceID:"22222222-2222-4222-8222-222222222222",
		JobID:"33333333-3333-4333-8333-333333333333",
		ClaimID:"44444444-4444-4444-8444-444444444444",
		RequestedAt:time.Date(2026,12,11,12,0,0,0,time.UTC),
	}
}

func TestAgentNATSJobClaimResolutionEnvelopeIsStrict(t *testing.T) {
	request:=validAgentNATSJobClaimResolutionFixture()
	payload,err:=encodeAgentNATSJobClaimResolutionRequest(request)
	if err!=nil { t.Fatal(err) }
	decoded,err:=decodeAgentNATSJobClaimResolutionRequest(payload)
	if err!=nil||decoded!=request { t.Fatalf("decoded request=%+v err=%v",decoded,err) }
	unknown:=append([]byte(nil),payload[:len(payload)-1]...)
	unknown=append(unknown,[]byte(`,"unexpected":true}`)...)
	if _,err:=decodeAgentNATSJobClaimResolutionRequest(unknown);err==nil { t.Fatal("unknown request field was accepted") }
	if _,err:=decodeAgentNATSJobClaimResolutionRequest(append(payload,[]byte("{}")...));err==nil { t.Fatal("trailing request JSON was accepted") }
	if _,err:=decodeAgentNATSJobClaimResolutionRequest(make([]byte,agentNATSJobClaimResolutionMaxBytes+1));err==nil { t.Fatal("oversized request was accepted") }
	invalid:=request;invalid.ClaimID="bad"
	if _,err:=encodeAgentNATSJobClaimResolutionRequest(invalid);err==nil { t.Fatal("invalid claim ID was accepted") }

	ack:=agentNATSJobClaimResolutionAck{
		ProtocolVersion:agentNATSWorkMessageVersion,Type:agentNATSJobClaimResolutionAckType,
		MessageID:request.MessageID,DeviceID:request.DeviceID,JobID:request.JobID,ClaimID:request.ClaimID,
		Accepted:true,HTTPStatus:http.StatusOK,JournalAction:"retain",
	}
	for _,action:=range []string{"retain","retire","retire_if_not_started"} {
		ack.JournalAction=action
		ackPayload,err:=encodeAgentNATSJobClaimResolutionAck(ack)
		if err!=nil { t.Fatalf("encode %s ACK: %v",action,err) }
		got,err:=decodeAgentNATSJobClaimResolutionAck(ackPayload)
		if err!=nil||got!=ack { t.Fatalf("decode %s ACK=%+v err=%v",action,got,err) }
	}
	negative:=ack;negative.Accepted=false;negative.HTTPStatus=http.StatusNotFound;negative.JournalAction="";negative.Error="job_target_not_found"
	if _,err:=encodeAgentNATSJobClaimResolutionAck(negative);err!=nil { t.Fatalf("encode negative ACK: %v",err) }
	negative.Accepted=true
	if _,err:=encodeAgentNATSJobClaimResolutionAck(negative);err==nil { t.Fatal("inconsistent ACK was accepted") }
}

func TestAgentNATSJobClaimResolutionCorrelationRejectsForeignClaim(t *testing.T) {
	request:=validAgentNATSJobClaimResolutionFixture()
	ack:=agentNATSJobClaimResolutionAck{
		ProtocolVersion:agentNATSWorkMessageVersion,Type:agentNATSJobClaimResolutionAckType,
		MessageID:request.MessageID,DeviceID:request.DeviceID,JobID:request.JobID,ClaimID:request.ClaimID,
		Accepted:true,HTTPStatus:http.StatusOK,JournalAction:"retain",
	}
	if err:=validateAgentNATSJobClaimResolutionCorrelation(ack,request);err!=nil { t.Fatal(err) }
	ack.ClaimID="aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	if err:=validateAgentNATSJobClaimResolutionCorrelation(ack,request);err==nil { t.Fatal("ACK for another claim was accepted") }
	ack.ClaimID=request.ClaimID;ack.Accepted=false;ack.HTTPStatus=http.StatusConflict;ack.JournalAction="";ack.Error="claim_not_found"
	if err:=validateAgentNATSJobClaimResolutionCorrelation(ack,request);err==nil {
		t.Fatal("negative ACK was treated as a successful journal action")
	} else {
		var statusErr *HTTPStatusError
		if !errors.As(err,&statusErr)||statusErr.StatusCode!=http.StatusConflict||statusErr.Code!="claim_not_found" {
			t.Fatalf("negative ACK error=%v",err)
		}
	}
}

func TestAgentClaimResolutionDoesNotFallBackToHTTPSWhenNATSUnavailable(t *testing.T) {
	var httpRequests int
	server:=httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
		httpRequests++;http.Error(w,"Agent claim resolution must not use HTTPS",http.StatusForbidden)
	}))
	defer server.Close()
	client:=&Client{
		cfg:Config{ServerURL:server.URL,DeviceID:"22222222-2222-4222-8222-222222222222",DeviceToken:"device-token"},
		http:server.Client(),
	}
	_,err:=client.resolveJobClaimNATS(context.Background(),
		"33333333-3333-4333-8333-333333333333","44444444-4444-4444-8444-444444444444")
	if err==nil||!strings.Contains(err.Error(),"remains retained for NATS retry") {
		t.Fatalf("claim-resolution error=%v; want retained NATS retry",err)
	}
	if httpRequests!=0 { t.Fatalf("claim resolution used HTTPS %d times",httpRequests) }
}

func TestAgentClaimResolutionOverrideReceivesExactClaimIdentity(t *testing.T) {
	client:=&Client{
		cfg:Config{DeviceID:"22222222-2222-4222-8222-222222222222"},
		jobClaimResolutionNATSOverride:func(_ context.Context,_ *Client,jobID,claimID string)(string,error){
			if jobID!="33333333-3333-4333-8333-333333333333"||claimID!="44444444-4444-4444-8444-444444444444" {
				return "",errors.New("wrong claim identity")
			}
			return "retire",nil
		},
	}
	action,err:=client.resolveJobClaimNATS(context.Background(),
		"33333333-3333-4333-8333-333333333333","44444444-4444-4444-8444-444444444444")
	if err!=nil||action!="retire" { t.Fatalf("action=%q err=%v",action,err) }
	var ignored map[string]any
	if err:=json.Unmarshal([]byte(`{"ignored":true}`),&ignored);err!=nil { t.Fatal(err) }
}
