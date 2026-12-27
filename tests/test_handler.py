import json,sys,types,pathlib
calls=[]
class ClientError(Exception):
    def __init__(self,resp,op): self.response=resp
boto3=types.ModuleType("boto3")
class S3:
    def put_public_access_block(self,**kw):
        calls.append(kw)
        if kw["Bucket"]=="fail-bucket": raise ClientError({"Error":{"Code":"AccessDenied"}},"Put")
boto3.client=lambda name:S3()
botocore=types.ModuleType("botocore"); exc=types.ModuleType("botocore.exceptions"); exc.ClientError=ClientError; botocore.exceptions=exc
sys.modules.update({"boto3":boto3,"botocore":botocore,"botocore.exceptions":exc})
sys.path.insert(0,str(pathlib.Path(__file__).parents[1]/"src/soar_responder"))
import handler
event=json.load(open(pathlib.Path(__file__).parent/"sample_asff_event.json"))
# EventBridge pattern check (subset matcher for this pattern shape)
f=event["detail"]["findings"][0]
assert event["source"]=="aws.securityhub" and f["RecordState"]=="ACTIVE" and f["Workflow"]["Status"]=="NEW" and f["Severity"]["Label"] in ("HIGH","CRITICAL") and f["Resources"][0]["Type"]=="AwsS3Bucket"
print("ASFF_PATTERN_SAMPLE_MATCH_OK")
r=handler.lambda_handler(event,None); assert r["remediated_count"]==1 and calls[0]["Bucket"]=="example-public-bucket"; print("HANDLER_SUCCESS_OK",r)
event["detail"]["findings"][0]["Resources"][0]["Id"]="arn:aws:s3:::fail-bucket"
try:
    handler.lambda_handler(event,None); raise AssertionError("should raise for DLQ")
except RuntimeError as e:
    assert "AccessDenied" in str(e); print("HANDLER_CLIENTERROR_DLQ_RAISE_OK")
# non-matching finding ignored
event["detail"]["findings"][0]["Severity"]["Label"]="LOW"
assert handler.lambda_handler(event,None)["remediated_count"]==0; print("HANDLER_FILTER_OK")
