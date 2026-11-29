import { Module } from "@nestjs/common";
import { AuthModule } from "../../auth/auth.module.js";
import { UsersModule } from "../../users/users.module.js";
import { GRANT_AUDIT, LedgerGrantAudit } from "./grant-audit.js";
import { OauthConnectionsController } from "./oauth-connections.controller.js";
import { OauthConnectionsService } from "./oauth-connections.service.js";

/** The audit sink comes from the global `CoreModule`. */
@Module({
  imports: [AuthModule, UsersModule],
  controllers: [OauthConnectionsController],
  providers: [OauthConnectionsService, { provide: GRANT_AUDIT, useClass: LedgerGrantAudit }],
})
export class OauthConnectionsModule {}
