// 確認コマンドを組み立てるための棚卸し（読み取りのみ）。リソース名を直書きしなくて済むようにする。
// 使い方: node scripts/inventory.ts --targets targets.json [--accounts sandbox-a] [--dry-run]
import { join } from "node:path";
import { credentialPrefix, loadTargets, parseArgs, selectAccounts, today } from "./lib/config.ts";
import { assertAccount } from "./lib/exec.ts";
import { type Check, runChecks } from "./lib/runner.ts";

const { options, lists, flags } = parseArgs(process.argv.slice(2));
const targets = loadTargets(options.targets ?? "targets.json");
const date = options.date ?? today();
const dryRun = flags.has("dry-run");

/** アカウント全体で 1 回だけ見るもの（グローバルなサービス）。 */
const GLOBAL: Check[] = [
  { id: "iam-roles", service: "iam", operation: "list-roles", args: ["--query", "Roles[].{n:RoleName,arn:Arn,trust:AssumeRolePolicyDocument,max:MaxSessionDuration}"] },
  { id: "iam-users", service: "iam", operation: "list-users", args: ["--query", "Users[].{n:UserName,created:CreateDate,pwLast:PasswordLastUsed}"] },
  { id: "iam-groups", service: "iam", operation: "list-groups", args: ["--query", "Groups[].GroupName"] },
  { id: "iam-oidc", service: "iam", operation: "list-open-id-connect-providers" },
  { id: "s3-buckets", service: "s3api", operation: "list-buckets", args: ["--query", "Buckets[].Name"] },
  { id: "cloudtrail-trails", service: "cloudtrail", operation: "describe-trails", args: ["--query", "trailList[].{n:Name,home:HomeRegion,multi:IsMultiRegionTrail,bucket:S3BucketName}"] },
  { id: "cloudfront-distributions", service: "cloudfront", operation: "list-distributions", args: ["--query", "DistributionList.Items[].{id:Id,domain:DomainName,aliases:Aliases.Items,waf:WebACLId}"] },
  { id: "wafv2-cloudfront", service: "wafv2", operation: "list-web-acls", args: ["--scope", "CLOUDFRONT"], region: "us-east-1" },
];

/** リージョンごとに見るもの。環境変数の値やコードは取らない（名前や設定だけ）。 */
function regional(region: string): Check[] {
  const suffix = region;
  return [
    { id: `elbv2-lbs.${suffix}`, service: "elbv2", operation: "describe-load-balancers", region, args: ["--query", "LoadBalancers[].{n:LoadBalancerName,arn:LoadBalancerArn,scheme:Scheme,sg:SecurityGroups,vpc:VpcId}"] },
    { id: `wafv2-regional.${suffix}`, service: "wafv2", operation: "list-web-acls", region, args: ["--scope", "REGIONAL"] },
    { id: `ecs-clusters.${suffix}`, service: "ecs", operation: "list-clusters", region },
    { id: `lambda-functions.${suffix}`, service: "lambda", operation: "list-functions", region, args: ["--query", "Functions[].{n:FunctionName,role:Role,rt:Runtime,vpc:VpcConfig.VpcId,envKeys:keys(Environment.Variables || `{}`)}"] },
    { id: `secrets.${suffix}`, service: "secretsmanager", operation: "list-secrets", region, args: ["--query", "SecretList[].{n:Name,arn:ARN,rot:RotationEnabled,owner:OwningService,last:LastAccessedDate}"] },
    { id: `vpcs.${suffix}`, service: "ec2", operation: "describe-vpcs", region, args: ["--query", "Vpcs[].{id:VpcId,cidr:CidrBlock,tags:Tags}"] },
    { id: `vpc-endpoints.${suffix}`, service: "ec2", operation: "describe-vpc-endpoints", region, args: ["--query", "VpcEndpoints[].{id:VpcEndpointId,svc:ServiceName,type:VpcEndpointType,vpc:VpcId,policy:PolicyDocument}"] },
    { id: `vpc-peering.${suffix}`, service: "ec2", operation: "describe-vpc-peering-connections", region, args: ["--query", "VpcPeeringConnections[].{id:VpcPeeringConnectionId,req:RequesterVpcInfo.{a:OwnerId,c:CidrBlock},acc:AccepterVpcInfo.{a:OwnerId,c:CidrBlock}}"] },
    { id: `security-groups.${suffix}`, service: "ec2", operation: "describe-security-groups", region, args: ["--query", "SecurityGroups[].{id:GroupId,n:GroupName,vpc:VpcId,in:IpPermissions,out:IpPermissionsEgress}"] },
    { id: `route-tables.${suffix}`, service: "ec2", operation: "describe-route-tables", region, args: ["--query", "RouteTables[].{id:RouteTableId,vpc:VpcId,subnets:Associations[].SubnetId,routes:Routes}"] },
    { id: `nat-gateways.${suffix}`, service: "ec2", operation: "describe-nat-gateways", region, args: ["--query", "NatGateways[].{id:NatGatewayId,subnet:SubnetId,vpc:VpcId,state:State}"] },
    { id: `ec2-instances.${suffix}`, service: "ec2", operation: "describe-instances", region, args: ["--query", "Reservations[].Instances[].{id:InstanceId,ami:ImageId,profile:IamInstanceProfile.Arn,pub:PublicIpAddress,imds:MetadataOptions.HttpTokens}"] },
    { id: `rds-instances.${suffix}`, service: "rds", operation: "describe-db-instances", region, args: ["--query", "DBInstances[].{id:DBInstanceIdentifier,engine:Engine,ver:EngineVersion,pub:PubliclyAccessible,pg:DBParameterGroups[].DBParameterGroupName,sg:VpcSecurityGroups[].VpcSecurityGroupId}"] },
    { id: `elasticache-serverless.${suffix}`, service: "elasticache", operation: "describe-serverless-caches", region, args: ["--query", "ServerlessCaches[].{n:ServerlessCacheName,sg:SecurityGroupIds,userGroup:UserGroupId}"] },
    { id: `ecr-repositories.${suffix}`, service: "ecr", operation: "describe-repositories", region, args: ["--query", "repositories[].{n:repositoryName,mutability:imageTagMutability,scanOnPush:imageScanningConfiguration.scanOnPush}"] },
    { id: `cognito-pools.${suffix}`, service: "cognito-idp", operation: "list-user-pools", region, args: ["--max-results", "60"] },
    { id: `codepipelines.${suffix}`, service: "codepipeline", operation: "list-pipelines", region },
    { id: `codecommit-repos.${suffix}`, service: "codecommit", operation: "list-repositories", region },
    { id: `codebuild-projects.${suffix}`, service: "codebuild", operation: "list-projects", region },
    { id: `sqs-queues.${suffix}`, service: "sqs", operation: "list-queues", region },
    { id: `sns-topics.${suffix}`, service: "sns", operation: "list-topics", region },
    { id: `log-groups.${suffix}`, service: "logs", operation: "describe-log-groups", region, args: ["--query", "logGroups[].{n:logGroupName,retention:retentionInDays,kms:kmsKeyId}"] },
    { id: `access-analyzers.${suffix}`, service: "accessanalyzer", operation: "list-analyzers", region },
    { id: `guardduty.${suffix}`, service: "guardduty", operation: "list-detectors", region },
  ];
}

let failed = false;
for (const account of selectAccounts(targets, lists.accounts)) {
  const prefix = credentialPrefix(targets, account);
  if (!dryRun) assertAccount(prefix, account.accountId);
  console.log(`== ${account.name}（${account.accountId}）${dryRun ? " [dry-run]" : ""}`);
  const checks = [...GLOBAL, ...account.regions.flatMap(regional)];
  const outDir = join(targets.outputDir, date, "inventory", account.name);
  const outcomes = runChecks(checks, { prefix, outDir, forbiddenAccountIds: targets.guard.forbiddenAccountIds, dryRun });
  if (outcomes.some((outcome) => outcome.status === "failed" || outcome.status === "rejected")) {
    failed = true;
    break;
  }
}
process.exit(failed ? 1 : 0);
