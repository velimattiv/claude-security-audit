// FIXTURE (vulnerable by design). One GraphQL endpoint, many fields: a review by
// route does not see that this field returns the statement's lines to anybody.
import { Parent, ResolveField, Resolver } from "@nestjs/graphql";

@Resolver("Statement")
export class StatementResolver {
  @ResolveField("lines")
  lines(@Parent() statement) {
    return readLines(statement.no);
  }
}
