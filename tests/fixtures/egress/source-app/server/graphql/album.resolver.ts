// FIXTURE (vulnerable by design). Sub-route egress: a GraphQL field resolver
// returns the album's rendered content with no gate. One endpoint (the GraphQL
// POST), many field-level egress points — route-granular review misses this.
import { Resolver, ResolveField, Parent } from "@nestjs/graphql";

@Resolver("Album")
export class AlbumResolver {
  @ResolveField("content")
  resolve(@Parent() album) {
    // returns sensitive bytes; no verification / ownership check
    return loadAlbumContent(album.id);
  }
}
